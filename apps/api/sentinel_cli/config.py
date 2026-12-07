"""Persistent CLI configuration with safe fallback and legacy theme migration."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Dict

from sentinel_cli.ui.theme import resolve_theme_name

CONFIG_PATH = Path.home() / ".sentinel_config.json"

DEFAULT_CONFIG: Dict[str, Any] = {
    "theme": "default",
    "box_style": "rounded",
    "show_animations": True,
    "compact_mode": False,
}

VALID_BOX_STYLES = ("rounded", "heavy", "double", "minimal", "ascii", "none")


def load_config(path: Path = CONFIG_PATH) -> Dict[str, Any]:
    """Load CLI config, migrating legacy themes and falling back on corrupt JSON."""
    cfg = dict(DEFAULT_CONFIG)
    if not path.exists():
        return cfg
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(raw, dict):
            raise ValueError("Config root must be a JSON object")
    except Exception as exc:
        print(f"! Warning: corrupt config at {path} ({exc}); using defaults.", file=sys.stderr)
        return cfg

    theme_name, _ = resolve_theme_name(raw.get("theme"))
    cfg["theme"] = theme_name

    box_style = str(raw.get("box_style", cfg["box_style"])).lower()
    cfg["box_style"] = box_style if box_style in VALID_BOX_STYLES else DEFAULT_CONFIG["box_style"]

    cfg["show_animations"] = bool(raw.get("show_animations", cfg["show_animations"]))
    cfg["compact_mode"] = bool(raw.get("compact_mode", cfg["compact_mode"]))
    return cfg


def save_config(cfg: Dict[str, Any], path: Path = CONFIG_PATH) -> None:
    """Persist CLI config to disk; errors go to stderr."""
    try:
        path.write_text(json.dumps(cfg, indent=2) + "\n", encoding="utf-8")
    except OSError as exc:
        print(f"! Warning: could not save config to {path}: {exc}", file=sys.stderr)


def reset_config(path: Path = CONFIG_PATH) -> Dict[str, Any]:
    """Reset config to defaults and persist."""
    cfg = dict(DEFAULT_CONFIG)
    save_config(cfg, path)
    return cfg
