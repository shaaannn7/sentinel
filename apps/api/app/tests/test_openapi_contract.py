"""Ensure checked-in OpenAPI JSON and generated TypeScript types stay synced with FastAPI."""

from __future__ import annotations

import importlib.util
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[4]
EXPORT_SCRIPT = REPO_ROOT / "scripts" / "export_openapi.py"


def test_openapi_and_ts_types_are_in_sync():
    spec = importlib.util.spec_from_file_location("export_openapi", EXPORT_SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    spec_json, ts_code = mod.build_artifacts()
    assert mod.OPENAPI_OUT.read_text(encoding="utf-8") == spec_json, (
        "docs/api/openapi.json is out of date; run python scripts/export_openapi.py"
    )
    assert mod.TS_OUT.read_text(encoding="utf-8") == ts_code, (
        "apps/web/src/lib/api/generated.ts is out of date; run python scripts/export_openapi.py"
    )
