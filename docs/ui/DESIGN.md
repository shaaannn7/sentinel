# SENTINEL Terminal UI Design System

## Principles
1. **Verdict first:** The verdict, score, and top contributing reasons appear at the top of every investigation report.
2. **Restraint:** At most one bordered element per default report; tables use whitespace and dim rules instead of heavy gridlines.
3. **Honesty:** Status lines and progress stages reflect real checks and real elapsed time—never hardcoded `"Online"` or synthetic sleeps.
4. **Robustness:** Layouts clamp to `60–100` columns, degrade cleanly at `< 80` columns, and support `NO_COLOR`, `TERM=dumb`, and ASCII fallback.
5. **Safety:** All email-derived strings pass through `sentinel_cli/ui/safe.py` (control-sequence stripping, Rich markup escaping, HTML escaping, and default URL/IP defanging).

## Semantic Tokens (`sentinel_cli/ui/theme.py`)
`verdict.malicious`, `verdict.suspicious`, `verdict.benign`, `verdict.unknown`, `text.primary`, `text.secondary`, `text.muted`, `accent`, `border.subtle`, `border.strong`, `surface`, `ok`, `warn`, `error`, `info`.

All 5 themes (`default`, `light`, `high-contrast`, `mono`, `neon`) are verified to meet WCAG AA (`>= 4.5:1`) contrast against `surface`. Legacy theme names (`cyberpunk`, `matrix`, `dracula`, `nord`, `crimson`, `tokyo-night`, `gold`) map automatically without error.

## Glyphs (`sentinel_cli/ui/glyphs.py`)
Single-width Unicode symbols (`● ○ ▲ ▼ ✓ ✗ ! › ▸ ─ │ ┌ └ ◆`) with automatic ASCII fallbacks (`* o ^ v + x ! > > - | + + *`) when `TERM` is `dumb`/`linux` or locale is non-UTF-8.

## Environment Variables & Flags
- `NO_COLOR`, `FORCE_COLOR`, `CLICOLOR`, `COLORTERM`, `TERM=dumb`
- `--color auto|always|never`, `--no-banner`, `--no-animation` / `--reduced-motion`, `--no-pager`, `--raw` / `--no-defang`, `--defang`, `--exit-code`, `--output table|json|plain`, `-q/--quiet`, `-v/--verbose`, `--debug`
