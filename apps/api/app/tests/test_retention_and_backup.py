"""Regression tests for scheduled retention purge, CLI commands, and backup/restore drill (P9-03)."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path
import shutil
import subprocess

from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from app.cli import main as cli_main
from app.models.investigation import Investigation
from app.models.tenant import AuditLog, Organization
from app.services.analysis.orchestrator import create_investigation_records
from app.services.artifact_storage import LocalArtifactStorage
from app.services.email_parser.models import ParsedEmail
from app.services.retention import run_scheduled_retention_purge
from app.services.worker_tasks import run_retention_purge_job, set_worker_session_factory
from app.db.base import Base


def test_scheduled_retention_purge_and_worker_job(monkeypatch, tmp_path: Path):
    """Scheduled sweep enforces per-tenant retention_days across active orgs only."""
    db_file = tmp_path / "retention.db"
    engine = create_engine(f"sqlite:///{db_file}", connect_args={"check_same_thread": False})
    TestingSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)
    upload_dir = tmp_path / "uploads"
    storage = LocalArtifactStorage(str(upload_dir))
    monkeypatch.setattr("app.main.storage", storage)
    set_worker_session_factory(TestingSession)

    old_ts = datetime.now(timezone.utc) - timedelta(days=45)
    fresh_ts = datetime.now(timezone.utc) - timedelta(days=2)

    with TestingSession() as db:
        db.add_all(
            [
                Organization(id="org-ret-30", slug="ret30", name="Ret30", is_active=True, retention_days=30),
                Organization(id="org-no-ret", slug="noret", name="NoRet", is_active=True, retention_days=None),
            ]
        )
        db.flush()

        for inv_id, tid, created_at, fname in (
            ("inv-old-1", "org-ret-30", old_ts, "old.eml"),
            ("inv-fresh-1", "org-ret-30", fresh_ts, "fresh.eml"),
            ("inv-noret-1", "org-no-ret", old_ts, "keep.eml"),
        ):
            stored_path, sha, size = storage.store(fname, b"From: a@b.test\r\nSubject: x\r\n\r\nhi", tenant_id=tid)
            parsed = ParsedEmail(subject="x", from_addr="a@b.test", to_addrs=["c@b.test"], plain_body="hi")
            inv, _art = create_investigation_records(
                db,
                investigation_id=inv_id,
                external_id=inv_id.upper(),
                subject="x",
                sender="a@b.test",
                filename=fname,
                file_path=stored_path,
                file_size=size,
                sha256=sha,
                parsed=parsed,
                tenant_id=tid,
            )
            inv.created_at = created_at
        db.commit()

    try:
        summary = run_retention_purge_job(request_id="req-purge-sweep-1")
        assert summary["organizations_checked"] == 1
        assert summary["deleted_investigations"] == 1
        assert summary["deleted_artifacts"] == 1

        with TestingSession() as db:
            remaining_ids = {row[0] for row in db.query(Investigation.id).all()}
            assert remaining_ids == {"inv-fresh-1", "inv-noret-1"}
            audit = (
                db.query(AuditLog)
                .filter(AuditLog.action == "retention.scheduled_purge", AuditLog.tenant_id == "org-ret-30")
                .first()
            )
            assert audit is not None
            assert audit.request_id == "req-purge-sweep-1"

        # Running a second time removes 0 rows cleanly (idempotent)
        with TestingSession() as db:
            second = run_scheduled_retention_purge(db, storage=storage)
            assert second["deleted_investigations"] == 0
    finally:
        set_worker_session_factory(None)


def test_cli_analyze_offline(tmp_path: Path, capsys):
    eml = tmp_path / "sample.eml"
    eml.write_bytes(
        b"From: Billing <billing@example.org>\r\n"
        b"To: analyst@example.org\r\n"
        b"Subject: Invoice verification\r\n\r\n"
        b"Please review https://example.org/doc\r\n"
    )
    rc = cli_main(["analyze", str(eml)])
    assert rc == 0
    captured = capsys.readouterr()
    assert '"verdict":' in captured.out
    assert '"risk_score":' in captured.out


def test_backup_verify_and_restore_drill_script(tmp_path: Path):
    """Execute a full backup -> checksum verify -> wipe -> restore drill using scripts/backup_restore.sh."""
    repo_root = Path(__file__).resolve().parents[4]
    script = repo_root / "scripts" / "backup_restore.sh"
    assert script.is_file()

    db_path = tmp_path / "sentinel.db"
    db_url = f"sqlite:///{db_path}"
    upload_dir = tmp_path / "uploads"
    backup_dir = tmp_path / "backups" / "drill-1"
    storage = LocalArtifactStorage(str(upload_dir))

    engine = create_engine(db_url, connect_args={"check_same_thread": False})
    TestingSession = sessionmaker(autocommit=False, autoflush=False, bind=engine)
    Base.metadata.create_all(bind=engine)

    with TestingSession() as db:
        db.add(Organization(id="org-drill", slug="drill", name="Drill Org", is_active=True))
        db.flush()
        stored_path, sha, size = storage.store("drill.eml", b"From: d@e.test\r\nSubject: Drill\r\n\r\nBody", tenant_id="org-drill")
        parsed = ParsedEmail(subject="Drill", from_addr="d@e.test", to_addrs=["t@e.test"], plain_body="Body")
        create_investigation_records(
            db,
            investigation_id="inv-drill-1",
            external_id="INV-DRILL-1",
            subject="Drill",
            sender="d@e.test",
            filename="drill.eml",
            file_path=stored_path,
            file_size=size,
            sha256=sha,
            parsed=parsed,
            tenant_id="org-drill",
        )
        db.commit()

    stored_file = Path(stored_path)
    assert stored_file.is_file()

    bash_bin = shutil.which("bash") or "/bin/bash"
    subprocess.run(  # noqa: S603
        [bash_bin, str(script), "backup", "--db-url", db_url, "--upload-dir", str(upload_dir), "--backup-dir", str(backup_dir)],
        check=True,
    )
    subprocess.run(  # noqa: S603
        [bash_bin, str(script), "verify", "--backup-dir", str(backup_dir)],
        check=True,
    )

    # Simulate catastrophic loss of live DB and uploads directory
    engine.dispose()
    db_path.unlink()
    for path in list(upload_dir.rglob("*")):
        if path.is_file():
            path.unlink()
    assert not db_path.exists()
    assert not stored_file.exists()

    # Restore from verified backup
    subprocess.run(  # noqa: S603
        [bash_bin, str(script), "restore", "--backup-dir", str(backup_dir), "--db-url", db_url, "--upload-dir", str(upload_dir)],
        check=True,
    )

    assert db_path.exists()
    assert stored_file.is_file()
    assert b"Drill" in stored_file.read_bytes()

    restored_engine = create_engine(db_url, connect_args={"check_same_thread": False})
    with restored_engine.connect() as conn:
        inv_count = conn.execute(text("SELECT COUNT(*) FROM investigations WHERE id = 'inv-drill-1'")).scalar_one()
        art_count = conn.execute(text("SELECT COUNT(*) FROM email_artifacts WHERE investigation_id = 'inv-drill-1'")).scalar_one()
        assert inv_count == 1
        assert art_count == 1
    restored_engine.dispose()
