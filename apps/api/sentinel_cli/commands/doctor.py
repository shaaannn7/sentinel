"""sentinel doctor: environment, DB, migration, upload dir, model, provider, and terminal health checks."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import sys
from pathlib import Path

from rich.console import Console

from sentinel_cli.ui.console import detect_color_system
from sentinel_cli.ui.glyphs import get_glyphs, supports_unicode
from sentinel_cli.ui.theme import ThemePalette


def run_doctor(console: Console, err_console: Console, theme: ThemePalette) -> int:
    """Run diagnostic checks and return 0 if all pass/warn, 1 on any fail."""
    _ = err_console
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

    # 2. Core & optional dependencies
    missing_core = [pkg for pkg in ("rich", "sqlalchemy", "fastapi", "pydantic") if importlib.util.find_spec(pkg) is None]
    if missing_core:
        _emit("FAIL", "Core dependencies", f"missing: {', '.join(missing_core)}", "pip install -r apps/api/requirements.lock")
    else:
        _emit("PASS", "Core dependencies", "rich, sqlalchemy, fastapi, pydantic")

    missing_opt = [pkg for pkg in ("prompt_toolkit", "watchdog", "sklearn", "skops") if importlib.util.find_spec(pkg) is None]
    if missing_opt:
        _emit("WARN", "Optional packages", f"missing: {', '.join(missing_opt)}", "Install full requirements.lock virtualenv for ML/watch")
    else:
        _emit("PASS", "Optional packages", "prompt_toolkit, watchdog, sklearn, skops")

    # 3. Database reachability and migration state
    try:
        from sqlalchemy import inspect, text
        from app.db.session import SessionLocal, engine
        from sentinel_cli.db import ensure_cli_db

        ensure_cli_db()
        db = SessionLocal()
        try:
            db.execute(text("SELECT 1"))
            insp = inspect(engine)
            org_cols = {c["name"] for c in insp.get_columns("organizations")} if "organizations" in insp.get_table_names() else set()
            if "allow_third_party_ai" in org_cols:
                _emit("PASS", "Database & schema", "reachable, schema up-to-date")
            else:
                _emit("WARN", "Database & schema", "reachable, missing allow_third_party_ai column", "Run schema upgrade")
        finally:
            db.close()
    except Exception as exc:
        _emit("FAIL", "Database & schema", str(exc).splitlines()[0][:60], "Check DATABASE_URL or database permissions")

    # 4. Upload directory permissions
    upload_dir = Path(os.environ.get("UPLOAD_DIR", "uploads"))
    if upload_dir.exists() and os.access(upload_dir, os.W_OK):
        _emit("PASS", "Upload directory", str(upload_dir))
    elif not upload_dir.exists():
        _emit("WARN", "Upload directory", f"{upload_dir} does not exist yet", f"mkdir -p {upload_dir}")
    else:
        _emit("FAIL", "Upload directory", f"{upload_dir} is not writable", f"chmod u+w {upload_dir}")

    # 5. ML model presence & manifest integrity
    ml_dir = Path(__file__).resolve().parents[2] / "app" / "brain" / "ml"
    model_file = ml_dir / "model.skops"
    manifest_file = ml_dir / "model_manifest.json"
    if model_file.exists() and manifest_file.exists():
        try:
            manifest = json.loads(manifest_file.read_text(encoding="utf-8"))
            expected = manifest.get("sha256")
            actual = hashlib.sha256(model_file.read_bytes()).hexdigest()
            if expected and actual != expected:
                _emit("FAIL", "ML model integrity", "SHA-256 mismatch", "Run './sentinel brain train'")
            else:
                _emit("PASS", "ML model", f"{model_file.name} verified")
        except Exception as exc:
            _emit("WARN", "ML model", f"manifest unreadable: {exc}", "Run './sentinel brain train'")
    elif model_file.exists():
        _emit("PASS", "ML model", f"{model_file.name} present")
    else:
        _emit("WARN", "ML model", "model.skops not present", "Run './sentinel brain train'")

    # 6. Provider configuration (never print secrets)
    try:
        from app.core.config import settings
        ai_prov = getattr(settings, "AI_PROVIDER", "mock") or "mock"
        intel_prov = getattr(settings, "THREAT_INTEL_PROVIDER", "not_configured") or "not_configured"
        has_key = bool(
            getattr(settings, "OPENAI_API_KEY", None)
            or os.environ.get("OPENAI_API_KEY")
            or os.environ.get("GEMINI_API_KEY")
            or os.environ.get("ANTHROPIC_API_KEY")
        )
    except Exception:
        ai_prov = os.environ.get("AI_PROVIDER", "mock")
        intel_prov = os.environ.get("THREAT_INTEL_PROVIDER", "not_configured")
        has_key = False
    key_state = "key configured" if has_key else "no external API key"
    if ai_prov != "mock" and not has_key:
        _emit("WARN", "Providers", f"AI={ai_prov} ({key_state}), Intel={intel_prov}", "Set AI provider API key")
    else:
        _emit("PASS", "Providers", f"AI={ai_prov} ({key_state}), Intel={intel_prov}")

    # 7. Terminal capabilities
    color_sys = detect_color_system("auto") or "none"
    uni = "utf-8" if supports_unicode() else "ascii"
    _emit("PASS", "Terminal", f"color={color_sys}, glyphs={uni}, width={console.width}")

    return 1 if has_fail else 0
