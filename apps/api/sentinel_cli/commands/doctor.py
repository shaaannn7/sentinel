"""sentinel doctor: environment, DB, model, provider, and terminal health checks."""

from __future__ import annotations

import os
import sys
from pathlib import Path
from typing import Tuple

from rich.console import Console

from sentinel_cli.ui.console import detect_color_system
from sentinel_cli.ui.glyphs import get_glyphs, supports_unicode
from sentinel_cli.ui.theme import ThemePalette


def run_doctor(console: Console, err_console: Console, theme: ThemePalette) -> int:
    """Run diagnostic checks and return 0 if all pass/warn, 1 on any fail."""
    g = get_glyphs()
    has_fail = False

    def _emit(status: str, label: str, detail: str, fix: str = "") -> None:
        nonlocal has_fail
        if status == "PASS":
            sym, style = g.check, theme.get("ok")
        elif status == "WARN":
            sym, style = g.bang, theme.get("warn")
        else:
            sym, style = g.cross, theme.get("error")
            has_fail = True
        console.print(f" [{style}]{sym} {status:<4}[/]  {label:<24} [{theme.get('text.secondary')}]{detail}[/]")
        if fix and status != "PASS":
            console.print(f"         [{theme.get('text.muted')}]{g.pointer} {fix}[/]")

    # 1. Python version
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    _emit("PASS" if sys.version_info >= (3, 10) else "FAIL", "Python", py_ver, "Upgrade to Python 3.10+")

    # 2. Dependencies
    missing: list[str] = []
    for pkg in ("rich", "sqlalchemy", "fastapi", "pydantic"):
        try:
            __import__(pkg)
        except ImportError:
            missing.append(pkg)
    if missing:
        _emit("FAIL", "Dependencies", f"missing: {', '.join(missing)}", "pip install -r apps/api/requirements.lock")
    else:
        _emit("PASS", "Dependencies", "rich, sqlalchemy, fastapi, pydantic")

    # 3. Database reachability
    try:
        from sqlalchemy import text
        from app.db.session import SessionLocal

        db = SessionLocal()
        try:
            db.execute(text("SELECT 1"))
            _emit("PASS", "Database", "reachable")
        finally:
            db.close()
    except Exception as exc:
        _emit("FAIL", "Database", str(exc).splitlines()[0][:60], "Check DATABASE_URL or run migrations")

    # 4. Upload directory permissions
    upload_dir = Path(os.environ.get("UPLOAD_DIR", "uploads"))
    if upload_dir.exists() and os.access(upload_dir, os.W_OK):
        _emit("PASS", "Upload directory", str(upload_dir))
    elif not upload_dir.exists():
        _emit("WARN", "Upload directory", f"{upload_dir} does not exist yet", f"mkdir -p {upload_dir}")
    else:
        _emit("FAIL", "Upload directory", f"{upload_dir} is not writable", f"chmod u+w {upload_dir}")

    # 5. Provider configuration (never print keys)
    ai_prov = os.environ.get("AI_PROVIDER", "mock")
    intel_prov = os.environ.get("THREAT_INTEL_PROVIDER", "mock")
    _emit("PASS", "Providers", f"AI={ai_prov}, Intel={intel_prov}")

    # 6. Terminal capabilities
    color_sys = detect_color_system("auto") or "none"
    uni = "utf-8" if supports_unicode() else "ascii"
    _emit("PASS", "Terminal", f"color={color_sys}, glyphs={uni}, width={console.width}")

    return 1 if has_fail else 0
