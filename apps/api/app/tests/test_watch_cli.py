"""Regression tests for folder watch mode and runtime dependencies."""

from __future__ import annotations

import importlib
from pathlib import Path


def test_watch_module_and_watchdog_dependencies_available():
    """Verify watchdog is installed and app.watch imports cleanly."""
    watchdog_observers = importlib.import_module("watchdog.observers")
    watch_module = importlib.import_module("app.watch")
    assert hasattr(watchdog_observers, "Observer")
    assert hasattr(watch_module, "run_watch")
    assert hasattr(watch_module, "WatchStats")


def test_watch_stats_and_non_eml_skip(tmp_path: Path):
    """Verify WatchStats tallies and non-.eml files are ignored without analysis."""
    from app.watch import WatchStats, _default_theme, _handle_new_file

    stats = WatchStats()
    seen: set[str] = set()
    ignored_file = tmp_path / "notes.txt"
    ignored_file.write_text("not an email")

    _handle_new_file(
        ignored_file,
        stats=stats,
        seen=seen,
        alert_only=None,
        t=_default_theme(),
        bx=None,
        sound=False,
    )
    assert stats.total == 0
    assert str(ignored_file) not in seen

    stats.record("BENIGN")
    stats.record("SUSPICIOUS")
    stats.record("PHISHING")
    stats.record("MALICIOUS")
    assert stats.total == 4
    assert stats.safe == 1
    assert stats.suspicious == 1
    assert stats.threats == 2


def test_watch_analyse_file_runs_deterministic_analyzers(monkeypatch):
    """Verify watch mode runs deterministic analyzers instead of empty findings."""
    from app.core.config import settings
    from app.watch import _analyse_file

    monkeypatch.setattr(settings, "TRUSTED_AUTHSERV_IDS", "mx.example")

    fixture = Path(__file__).resolve().parent / "fixtures" / "phishing-like.eml"
    verdict, score, confidence, _explanation, _elapsed = _analyse_file(fixture)
    assert verdict in {"PHISHING", "MALICIOUS"}
    assert score >= 40
    assert confidence in {"LOW", "MEDIUM", "HIGH"}


def test_cli_analyze_rejects_deep_mime_without_orphan_file(tmp_path: Path, monkeypatch):
    """Verify CLI analyze parses before storing so rejected messages leave no orphan files."""
    import pytest
    import cli
    from app.services.artifact_storage import LocalArtifactStorage

    deep_eml = tmp_path / "deep.eml"
    payload = b"From: a@example.com\r\nSubject: Deep\r\n"
    for i in range(12):
        payload += f"MIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b{i}\"\r\n\r\n--b{i}\r\n".encode()
    payload += b"Content-Type: text/plain\r\n\r\nLeaf\r\n"
    for i in range(11, -1, -1):
        payload += f"--b{i}--\r\n".encode()
    deep_eml.write_bytes(payload)

    upload_dir = tmp_path / "uploads"
    monkeypatch.setattr(cli, "storage", LocalArtifactStorage(str(upload_dir)))
    with pytest.raises(ValueError, match="MIME nesting"):
        cli.analyze_file(str(deep_eml))
    assert list(upload_dir.iterdir()) == []
