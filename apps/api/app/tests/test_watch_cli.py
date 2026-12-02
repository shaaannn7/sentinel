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
