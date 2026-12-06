"""Export deterministic FastAPI OpenAPI spec and TypeScript schema types.

Usage:
    python scripts/export_openapi.py          # Generate docs/api/openapi.json and apps/web/src/lib/api/generated.ts
    python scripts/export_openapi.py --check  # Fail non-zero if committed artifacts are out of date
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parent.parent
API_DIR = REPO_ROOT / "apps" / "api"
OPENAPI_OUT = REPO_ROOT / "docs" / "api" / "openapi.json"
TS_OUT = REPO_ROOT / "apps" / "web" / "src" / "lib" / "api" / "generated.ts"

_IDENT_RE = re.compile(r"^[A-Za-z_$][A-Za-z0-9_$]*$")


def _ts_prop_name(name: str) -> str:
    return name if _IDENT_RE.match(name) else json.dumps(name)


def _schema_to_ts(schema: dict[str, Any]) -> str:
    if "$ref" in schema:
        ref = schema["$ref"]
        return ref.rsplit("/", 1)[-1]

    if "const" in schema:
        return json.dumps(schema["const"])

    if "enum" in schema:
        return " | ".join(json.dumps(v) for v in schema["enum"]) or "never"

    if "anyOf" in schema:
        parts = [_schema_to_ts(sub) for sub in schema["anyOf"]]
        deduped: list[str] = []
        for p in parts:
            if p not in deduped:
                deduped.append(p)
        return " | ".join(deduped) or "unknown"

    if "allOf" in schema:
        parts = [_schema_to_ts(sub) for sub in schema["allOf"]]
        return " & ".join(parts) or "unknown"

    schema_type = schema.get("type")
    if isinstance(schema_type, list):
        return " | ".join(_schema_to_ts({**schema, "type": t}) for t in schema_type)

    if schema_type == "string":
        return "string"
    if schema_type in ("integer", "number"):
        return "number"
    if schema_type == "boolean":
        return "boolean"
    if schema_type == "null":
        return "null"

    if schema_type == "array":
        items = schema.get("items")
        inner = _schema_to_ts(items) if isinstance(items, dict) else "unknown"
        return f"Array<{inner}>"

    if schema_type == "object" or "properties" in schema or "additionalProperties" in schema:
        props = schema.get("properties")
        if isinstance(props, dict) and props:
            required = set(schema.get("required", []))
            lines = []
            for key in sorted(props.keys()):
                opt = "" if key in required else "?"
                lines.append(f"  {_ts_prop_name(key)}{opt}: {_schema_to_ts(props[key])};")
            return "{\n" + "\n".join(lines) + "\n}"
        addl = schema.get("additionalProperties")
        if isinstance(addl, dict):
            return f"Record<string, {_schema_to_ts(addl)}>"
        if addl is False:
            return "Record<string, never>"
        return "Record<string, unknown>"

    return "unknown"


def render_typescript(spec: dict[str, Any]) -> str:
    """Render deterministic TypeScript types from an OpenAPI 3.x document."""
    schemas: dict[str, dict[str, Any]] = spec.get("components", {}).get("schemas", {})
    lines = [
        "/* eslint-disable */",
        "/**",
        " * AUTO-GENERATED FILE - DO NOT EDIT DIRECTLY.",
        " * Generated from FastAPI OpenAPI schema by scripts/export_openapi.py",
        " */",
        "",
        "export interface ApiErrorEnvelope {",
        "  error: string;",
        "  code: string;",
        "  request_id: string;",
        "  details?: Array<{",
        "    loc: Array<string | number>;",
        "    msg: string;",
        "    type: string;",
        "  }>;",
        "}",
        "",
    ]

    for name in sorted(schemas.keys()):
        defn = schemas[name]
        safe_name = re.sub(r"[^A-Za-z0-9_]", "_", name)
        ts_body = _schema_to_ts(defn)
        if ts_body.startswith("{\n"):
            lines.append(f"export interface {safe_name} {ts_body}")
        else:
            lines.append(f"export type {safe_name} = {ts_body};")
        lines.append("")

    return "\n".join(lines).rstrip() + "\n"


def build_artifacts() -> tuple[str, str]:
    sys.path.insert(0, str(API_DIR))
    from app.main import app

    spec = app.openapi()
    spec_json = json.dumps(spec, indent=2, sort_keys=True) + "\n"
    ts_code = render_typescript(spec)
    return spec_json, ts_code


def main() -> int:
    parser = argparse.ArgumentParser(description="Export and check SENTINEL OpenAPI artifacts")
    parser.add_argument("--check", action="store_true", help="Check whether checked-in files match app.openapi()")
    args = parser.parse_args()

    spec_json, ts_code = build_artifacts()

    if args.check:
        if not OPENAPI_OUT.exists() or OPENAPI_OUT.read_text(encoding="utf-8") != spec_json:
            print(f"OUT OF DATE: {OPENAPI_OUT}", file=sys.stderr)
            return 1
        if not TS_OUT.exists() or TS_OUT.read_text(encoding="utf-8") != ts_code:
            print(f"OUT OF DATE: {TS_OUT}", file=sys.stderr)
            return 1
        print("OpenAPI JSON and generated TypeScript types are up to date.")
        return 0

    OPENAPI_OUT.parent.mkdir(parents=True, exist_ok=True)
    TS_OUT.parent.mkdir(parents=True, exist_ok=True)
    OPENAPI_OUT.write_text(spec_json, encoding="utf-8")
    TS_OUT.write_text(ts_code, encoding="utf-8")
    print(f"Wrote {OPENAPI_OUT} and {TS_OUT}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
