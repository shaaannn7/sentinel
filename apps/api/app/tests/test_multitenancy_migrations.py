"""TDD regression tests for P3-01: multi-tenancy models, reversible migrations, and RLS DDL."""

from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import create_engine, inspect, text


def test_multitenancy_migration_backfills_and_reverses_cleanly(tmp_path, monkeypatch):
    """Upgrading from 20261202_api_keys backfills tenant_id to default org and downgrades cleanly."""
    from alembic import command
    from alembic.config import Config
    from app.models.tenant import DEFAULT_TENANT_ID

    monkeypatch.delenv("DATABASE_URL", raising=False)

    db_file = tmp_path / "mt_migration.db"
    db_url = f"sqlite:///{db_file}"
    cfg = Config("alembic.ini")
    cfg.set_main_option("sqlalchemy.url", db_url)

    command.upgrade(cfg, "38907ae8a829")
    engine = create_engine(db_url)
    now_iso = datetime.now(timezone.utc).isoformat()
    with engine.begin() as conn:
        conn.execute(text("ALTER TABLE investigations ADD COLUMN score_version VARCHAR(32) NOT NULL DEFAULT '2026.10'"))
        conn.execute(
            text(
                "INSERT INTO investigations (id, external_id, status, verdict, risk_score, confidence, "
                "confidence_level, score_breakdown, score_version, analysis_warnings, created_at, updated_at) "
                "VALUES ('inv-legacy', 'INV-LEGACY1', 'completed', 'phishing', 65.0, 80.0, 'HIGH', '{}', '2026.10', '[]', :ts, :ts)"
            ),
            {"ts": now_iso},
        )
        conn.execute(
            text(
                "INSERT INTO email_artifacts (id, investigation_id, filename, file_path, file_size, mime_type, sha256, created_at) "
                "VALUES ('art-legacy', 'inv-legacy', 'phish.eml', '/tmp/phish.eml', 120, 'message/rfc822', 'abc', :ts)"
            ),
            {"ts": now_iso},
        )
        conn.execute(
            text(
                "INSERT INTO findings (id, investigation_id, severity, category, title, description, confidence, evidence_refs, source, points, created_at) "
                "VALUES ('FND-1', 'inv-legacy', 'HIGH', 'CONTENT', 'Test', 'Desc', 'HIGH', '[]', 'rules', 20, :ts)"
            ),
            {"ts": now_iso},
        )
    command.stamp(cfg, "20261004_score_version")
    command.upgrade(cfg, "20261202_api_keys")
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO api_keys (id, name, role, key_prefix, key_hash, is_active, created_at) "
                "VALUES ('key-legacy', 'legacy-admin', 'admin', 'snt_dead', 'sha256$salt$deadbeef', 1, :ts)"
            ),
            {"ts": now_iso},
        )

    command.upgrade(cfg, "head")
    inspector = inspect(engine)
    tables = set(inspector.get_table_names())
    assert {"organizations", "users", "memberships", "refresh_tokens", "audit_logs"}.issubset(tables)

    tenant_tables = (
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
    for table in tenant_tables:
        cols = {c["name"]: c for c in inspector.get_columns(table)}
        assert "tenant_id" in cols, f"Missing tenant_id column on {table}"
        assert cols["tenant_id"]["nullable"] is False, f"tenant_id must be NOT NULL on {table}"

    with engine.connect() as conn:
        default_org = conn.execute(
            text("SELECT slug, is_active FROM organizations WHERE id = :id"),
            {"id": DEFAULT_TENANT_ID},
        ).fetchone()
        assert default_org is not None
        assert default_org[0] == "default"

        assert conn.execute(text("SELECT tenant_id FROM investigations WHERE id = 'inv-legacy'")).scalar_one() == DEFAULT_TENANT_ID
        assert conn.execute(text("SELECT tenant_id FROM email_artifacts WHERE id = 'art-legacy'")).scalar_one() == DEFAULT_TENANT_ID
        assert conn.execute(text("SELECT tenant_id FROM findings WHERE id = 'FND-1'")).scalar_one() == DEFAULT_TENANT_ID
        assert conn.execute(text("SELECT tenant_id FROM api_keys WHERE id = 'key-legacy'")).scalar_one() == DEFAULT_TENANT_ID

    command.downgrade(cfg, "20261202_api_keys")
    inspector_after = inspect(engine)
    assert "organizations" not in inspector_after.get_table_names()
    assert "audit_logs" not in inspector_after.get_table_names()
    for table in tenant_tables:
        cols_after = {c["name"] for c in inspector_after.get_columns(table)}
        assert "tenant_id" not in cols_after
    with engine.connect() as conn:
        assert conn.execute(text("SELECT COUNT(*) FROM investigations WHERE id = 'inv-legacy'")).scalar_one() == 1
        assert conn.execute(text("SELECT COUNT(*) FROM api_keys WHERE id = 'key-legacy'")).scalar_one() == 1
    engine.dispose()


def test_postgres_rls_statements_cover_all_tenant_tables():
    """PostgreSQL RLS generator enables row-level security and tenant_id policies for all tenant tables."""
    from app.db.tenant import TENANT_OWNED_TABLES, build_postgres_rls_statements

    stmts = build_postgres_rls_statements()
    joined = "\n".join(stmts)
    for table in TENANT_OWNED_TABLES:
        assert f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY" in joined
        assert f"CREATE POLICY {table}_tenant_isolation ON {table}" in joined
    assert "app.current_tenant_id" in joined


def test_ensure_local_schema_upgrades_sqlite_legacy_tables(tmp_path):
    """ensure_local_schema safely upgrades pre-multitenancy local CLI SQLite databases."""
    from app.db.session import ensure_local_schema_for_engine
    from app.models.tenant import DEFAULT_TENANT_ID

    db_file = tmp_path / "cli_legacy.db"
    engine = create_engine(f"sqlite:///{db_file}")
    with engine.begin() as conn:
        conn.execute(text("CREATE TABLE investigations (id VARCHAR(36) PRIMARY KEY, external_id VARCHAR(64))"))
        conn.execute(text("INSERT INTO investigations (id, external_id) VALUES ('i1', 'INV-1')"))

    ensure_local_schema_for_engine(engine)
    inspector = inspect(engine)
    assert "organizations" in inspector.get_table_names()
    inv_cols = {c["name"] for c in inspector.get_columns("investigations")}
    assert "tenant_id" in inv_cols
    with engine.connect() as conn:
        assert conn.execute(text("SELECT tenant_id FROM investigations WHERE id = 'i1'")).scalar_one() == DEFAULT_TENANT_ID
        org = conn.execute(text("SELECT slug FROM organizations WHERE id = :id"), {"id": DEFAULT_TENANT_ID}).scalar_one()
        assert org == "default"
    engine.dispose()


def test_create_investigation_records_propagates_tenant_id_to_all_children(tmp_path):
    """Creating and analyzing an investigation sets non-default tenant_id on all child tables."""
    from email.message import EmailMessage

    from sqlalchemy.orm import sessionmaker
    from sqlalchemy.pool import StaticPool

    from app.db.base import Base
    from app.models.ai_audit import AIAudit
    from app.models.analysis import AnalysisStage, Evidence, Finding, TimelineEvent
    from app.models.email_artifact import (
        ArtifactAttachment,
        AuthenticationResult,
        EmailHeader,
        Indicator,
        ReceivedHop,
    )
    from app.models.tenant import Organization
    from app.services.ai_investigation import run_agent
    from app.services.analysis.orchestrator import create_investigation_records
    from app.services.email_parser import parse_email
    from app.services.llm_provider import LLMProvider

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool)
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, autocommit=False, autoflush=False)

    msg = EmailMessage()
    msg["From"] = "phish@paypa1-example.test"
    msg["To"] = "victim@example.net"
    msg["Subject"] = "Urgent verification"
    msg["Authentication-Results"] = "mx.example; spf=fail dkim=fail dmarc=fail"
    msg["Received"] = "from bad.example ([198.51.100.10]) by mx.example; Tue, 01 Jan 2024 00:00:00 +0000"
    msg.set_content("Verify now at https://paypa1-example.test/login")
    msg.add_attachment(b"MZ\x90\x00", maintype="application", subtype="octet-stream", filename="invoice.exe")
    parsed = parse_email(msg.as_bytes())

    org_id = "11111111-2222-3333-4444-555555555555"
    with Session() as db:
        db.add(Organization(id=org_id, slug="acme", name="Acme Corp"))
        db.flush()
        inv, art = create_investigation_records(
            db,
            investigation_id="inv-tenant-1",
            external_id="INV-TENANT1",
            subject=parsed.subject,
            sender=parsed.from_addr,
            filename="phish.eml",
            file_path=str(tmp_path / "phish.eml"),
            file_size=len(msg.as_bytes()),
            sha256="deadbeef",
            parsed=parsed,
            tenant_id=org_id,
        )
        run_agent(db, inv, "header", provider=LLMProvider())
        db.commit()

        assert inv.tenant_id == org_id
        assert art.tenant_id == org_id
        for model in (
            EmailHeader,
            ArtifactAttachment,
            Indicator,
            AuthenticationResult,
            ReceivedHop,
            AnalysisStage,
            Evidence,
            Finding,
            TimelineEvent,
            AIAudit,
        ):
            rows = db.query(model).all()
            assert rows, f"Expected persisted rows for {model.__name__}"
            assert all(r.tenant_id == org_id for r in rows), f"tenant_id mismatch on {model.__name__}"
    engine.dispose()


def test_local_artifact_storage_tenant_partition_and_safe_delete(tmp_path):
    """LocalArtifactStorage partitions tenant files under tenants/<id> and enforces containment on delete."""
    from app.services.artifact_storage import LocalArtifactStorage

    storage = LocalArtifactStorage(str(tmp_path))
    path, _digest, _size = storage.store("../../evil.eml", b"hello", tenant_id="org-alpha")
    assert "/tenants/org-alpha/" in path.replace("\\", "/")
    assert path.endswith("_evil.eml")
    assert storage.delete(path) is True
    assert storage.delete(path) is False

    outside = tmp_path.parent / "outside.txt"
    outside.write_text("keep")
    try:
        assert storage.delete(str(outside)) is False
        assert outside.exists()
    finally:
        outside.unlink(missing_ok=True)
