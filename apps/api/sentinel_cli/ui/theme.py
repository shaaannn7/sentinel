"""Semantic design tokens, WCAG AA verified palettes, and legacy theme mapping."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Tuple

SEMANTIC_TOKENS: Tuple[str, ...] = (
    "verdict.malicious",
    "verdict.suspicious",
    "verdict.benign",
    "verdict.unknown",
    "text.primary",
    "text.secondary",
    "text.muted",
    "accent",
    "border.subtle",
    "border.strong",
    "surface",
    "ok",
    "warn",
    "error",
    "info",
)

# Tokens that represent foreground text rendered against `surface`
TEXT_TOKENS: Tuple[str, ...] = (
    "verdict.malicious",
    "verdict.suspicious",
    "verdict.benign",
    "verdict.unknown",
    "text.primary",
    "text.secondary",
    "text.muted",
    "accent",
    "ok",
    "warn",
    "error",
    "info",
)

THEME_ALIASES: Dict[str, str] = {
    "cyberpunk": "neon",
    "matrix": "default",
    "dracula": "default",
    "nord": "default",
    "crimson": "high-contrast",
    "tokyo-night": "default",
    "gold": "default",
}


@dataclass(frozen=True)
class ThemePalette:
    name: str
    description: str
    is_dark: bool
    is_mono: bool
    tokens: Dict[str, str]

    def get(self, token: str, default: str = "") -> str:
        return self.tokens.get(token, default)


THEMES: Dict[str, ThemePalette] = {
    "default": ThemePalette(
        name="Default",
        description="Restrained dark palette with high-contrast semantic tokens",
        is_dark=True,
        is_mono=False,
        tokens={
            "surface": "#0d1117",
            "text.primary": "#e6edf3",
            "text.secondary": "#b1bac4",
            "text.muted": "#8b949e",
            "accent": "#58a6ff",
            "border.subtle": "#30363d",
            "border.strong": "#6e7681",
            "verdict.malicious": "#ff7b72",
            "verdict.suspicious": "#e3b341",
            "verdict.benign": "#3fb950",
            "verdict.unknown": "#8b949e",
            "ok": "#3fb950",
            "warn": "#e3b341",
            "error": "#ff7b72",
            "info": "#58a6ff",
        },
    ),
    "light": ThemePalette(
        name="Light",
        description="Clean light palette for bright terminals",
        is_dark=False,
        is_mono=False,
        tokens={
            "surface": "#ffffff",
            "text.primary": "#1f2328",
            "text.secondary": "#424a53",
            "text.muted": "#59636e",
            "accent": "#0969da",
            "border.subtle": "#d0d7de",
            "border.strong": "#8c959f",
            "verdict.malicious": "#cf222e",
            "verdict.suspicious": "#9a6700",
            "verdict.benign": "#116329",
            "verdict.unknown": "#59636e",
            "ok": "#116329",
            "warn": "#9a6700",
            "error": "#cf222e",
            "info": "#0969da",
        },
    ),
    "high-contrast": ThemePalette(
        name="High Contrast",
        description="Maximum contrast dark palette for accessibility",
        is_dark=True,
        is_mono=False,
        tokens={
            "surface": "#000000",
            "text.primary": "#ffffff",
            "text.secondary": "#e6e6e6",
            "text.muted": "#b3b3b3",
            "accent": "#79c0ff",
            "border.subtle": "#6e7681",
            "border.strong": "#ffffff",
            "verdict.malicious": "#ff8080",
            "verdict.suspicious": "#ffd166",
            "verdict.benign": "#56d364",
            "verdict.unknown": "#b3b3b3",
            "ok": "#56d364",
            "warn": "#ffd166",
            "error": "#ff8080",
            "info": "#79c0ff",
        },
    ),
    "mono": ThemePalette(
        name="Mono",
        description="No-color theme relying on weight and symbols",
        is_dark=True,
        is_mono=True,
        tokens={
            "surface": "#000000",
            "text.primary": "#ffffff",
            "text.secondary": "#d0d0d0",
            "text.muted": "#9e9e9e",
            "accent": "#ffffff",
            "border.subtle": "#767676",
            "border.strong": "#ffffff",
            "verdict.malicious": "#ffffff",
            "verdict.suspicious": "#d0d0d0",
            "verdict.benign": "#d0d0d0",
            "verdict.unknown": "#9e9e9e",
            "ok": "#ffffff",
            "warn": "#d0d0d0",
            "error": "#ffffff",
            "info": "#d0d0d0",
        },
    ),
    "neon": ThemePalette(
        name="Neon",
        description="Expressive dark neon palette",
        is_dark=True,
        is_mono=False,
        tokens={
            "surface": "#0a0e17",
            "text.primary": "#e2f1ff",
            "text.secondary": "#a9c7e8",
            "text.muted": "#839bb8",
            "accent": "#00e5ff",
            "border.subtle": "#1f3552",
            "border.strong": "#00e5ff",
            "verdict.malicious": "#ff5c7c",
            "verdict.suspicious": "#ffd166",
            "verdict.benign": "#39e58c",
            "verdict.unknown": "#839bb8",
            "ok": "#39e58c",
            "warn": "#ffd166",
            "error": "#ff5c7c",
            "info": "#00e5ff",
        },
    ),
}


def resolve_theme_name(name: str | None) -> Tuple[str, bool]:
    """Resolve a theme name or legacy alias to a canonical theme name.

    Returns (canonical_name, was_aliased).
    """
    if not name:
        return "default", False
    key = name.strip().lower()
    if key in THEMES:
        return key, False
    if key in THEME_ALIASES:
        return THEME_ALIASES[key], True
    return "default", True


def get_theme(name: str | None = None) -> ThemePalette:
    canonical, _ = resolve_theme_name(name)
    return THEMES[canonical]


def _hex_to_rgb(hex_color: str) -> Tuple[int, int, int]:
    h = hex_color.lstrip("#")
    return int(h[0:2], 16), int(h[2:4], 16), int(h[4:6], 16)


def _relative_luminance(rgb: Tuple[int, int, int]) -> float:
    def channel(c: int) -> float:
        s = c / 255.0
        return s / 12.92 if s <= 0.03928 else ((s + 0.055) / 1.055) ** 2.4

    r, g, b = rgb
    return 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b)


def contrast_ratio(fg_hex: str, bg_hex: str) -> float:
    """Compute WCAG 2.1 contrast ratio between two hex colors."""
    l1 = _relative_luminance(_hex_to_rgb(fg_hex))
    l2 = _relative_luminance(_hex_to_rgb(bg_hex))
    lighter, darker = max(l1, l2), min(l1, l2)
    return (lighter + 0.05) / (darker + 0.05)


def check_theme_contrast(min_ratio: float = 4.5) -> Dict[str, Dict[str, float]]:
    """Return failing {theme_name: {token: ratio}} pairs below min_ratio."""
    failures: Dict[str, Dict[str, float]] = {}
    for theme_name, palette in THEMES.items():
        bg = palette.tokens["surface"]
        theme_fails: Dict[str, float] = {}
        for token in TEXT_TOKENS:
            fg = palette.tokens[token]
            ratio = contrast_ratio(fg, bg)
            if ratio < min_ratio:
                theme_fails[token] = round(ratio, 2)
        if theme_fails:
            failures[theme_name] = theme_fails
    return failures
