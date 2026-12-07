"""Operational and quick-start CLI entrypoints for SENTINEL (`python -m app.cli`)."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Sequence

from app.core.config import settings
from app.core.logging import setup_logging
from app.db.session import SessionLocal, ensure_local_schema
from app.services.analysis.orchestrator import run as run_analysis
from app.services.email_parser.parser import parse_email
from app.services.retention import run_scheduled_retention_purge


def _cmd_analyze(file_path: str) -> int:
    target = Path(file_path)
    if not target.is_file():
        print(json.dumps({"error": f"File not found: {file_path}"}))
        return 1
    raw = target.read_bytes()
    parsed = parse_email(raw, max_mime_depth=settings.MAX_MIME_DEPTH)
    output = run_analysis(parsed, investigation_id=None, db=None)
    score = output["score"]
    payload = {
        "file": str(target),
        "subject": parsed.subject,
        "from_addr": parsed.from_addr,
        "verdict": score.verdict,
        "risk_score": score.score,
        "confidence": score.confidence,
        "completeness": score.completeness,
        "finding_count": len(output["findings"]),
        "findings": [
            {
                "rule_id": f.rule_id,
                "severity": f.severity,
                "title": f.title,
                "points": f.points,
            }
            for f in output["findings"]
        ],
    }
    print(json.dumps(payload, indent=2))
    return 0


def _cmd_purge_expired(tenant_id: str | None) -> int:
    ensure_local_schema()
    with SessionLocal() as db:
        summary = run_scheduled_retention_purge(db, tenant_id=tenant_id)
    print(json.dumps(summary, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="sentinel", description="SENTINEL operational CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    analyze_p = sub.add_parser("analyze", help="Run offline deterministic analysis on an .eml file")
    analyze_p.add_argument("path", help="Path to the RFC-822 .eml file")

    purge_p = sub.add_parser("purge-expired", help="Enforce organization retention_days policies")
    purge_p.add_argument("--tenant-id", default=None, help="Restrict purge to one tenant ID")

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    setup_logging(
        log_level=settings.LOG_LEVEL,
        json_format=settings.LOG_FORMAT.strip().lower() == "json",
    )
    args = build_parser().parse_args(list(argv) if argv is not None else None)
    if args.command == "analyze":
        return _cmd_analyze(args.path)
    if args.command == "purge-expired":
        return _cmd_purge_expired(args.tenant_id)
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
