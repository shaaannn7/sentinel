# SENTINEL Terminal UI Design System

## Design Principles
1. **Verdict first:** Verdict label, score, gauge, and top contributing "Why" findings lead every investigation output.
2. **Restraint:** Prefer typography, spacing, and subtle horizontal rules over nested boxes. Use at most one bordered panel in compact/default views (`banner` on interactive/`status`).
3. **Honesty:** Status lines, posture charts, and stage progress reflect real checks (`SELECT 1`, config/env state, real stage callbacks) with zero hardcoded `"Online"` or synthetic delays.
4. **Robustness:** Layouts clamp between `60` and `100` columns, stack below `80` columns, and fall back to ASCII glyphs and monochrome styles when `NO_COLOR`, `TERM=dumb`, non-UTF-8, or piped output is detected.
5. **Safety:** All email-derived values (subject, sender, headers, findings, indicators, hops, AI outputs, errors) pass through `sentinel_cli/ui/safe.py` to strip ANSI/CSI/OSC/BEL/BS/CR/bidi/zero-width sequences, neutralize Rich markup, HTML-escape exports, and defang URLs/IPs by default.

## Semantic Design Tokens (`sentinel_cli/ui/theme.py`)
Every component consumes semantic tokens exclusively:
- Verdicts: `verdict.malicious`, `verdict.suspicious`, `verdict.benign`, `verdict.unknown`
- Typography: `text.primary`, `text.secondary`, `text.muted`, `accent`
- Structure: `surface`, `border.subtle`, `border.strong`
- Status: `ok`, `warn`, `error`, `info`

Five themes ship with verified `>= 4.5:1` WCAG AA contrast against `surface`:
- `default` (calm high-contrast dark, default)
- `light` (clean light theme)
- `high-contrast` (maximum contrast dark)
- `mono` (no color; weight + symbols)
- `neon` (expressive dark accent)

Legacy theme names (`cyberpunk`, `matrix`, `dracula`, `nord`, `crimson`, `tokyo-night`, `gold`) automatically map to supported themes via `resolve_theme_name()`.

## Glyph Set (`sentinel_cli/ui/glyphs.py`)
Single-width Unicode symbols with automatic ASCII fallbacks when locale is non-UTF-8 or `TERM` is `dumb`/`linux`:
`● ○ ▲ ▼ ✓ ✗ ! › ▸ ─ │ ┌ └ ◆` -> `* o ^ v + x ! > > - | + + *`

## Layout Rules (`sentinel_cli/ui/layout.py`)
- `effective_width(console, min_width=60, max_width=100)` clamps width for scannable line lengths.
- `build_kv_table(...)` renders two columns at `>= 80` cols and stacks to single column `< 80` cols.
- `maybe_page(...)` pages long TTY output through `$PAGER` (`less -RFX` default), disabled when piped or with `--no-pager`.

## Animation Rules (`sentinel_cli/ui/console.py`, `ui/components/motion.py`, `ui/components/spinner.py`)
- All animations check `should_animate()`, returning `False` when non-TTY, `NO_COLOR`, `CI`, `TERM=dumb`, config `show_animations: false`, or `--no-animation` / `--reduced-motion` is set.
- Animations use `auto_refresh=False` event/step updates on `Live(transient=True)` so final rendered frames equal static renders identically, remain skippable on keypress, and consume `< 1 ms` CPU across reveal frames.

## Adding a New Component
1. Place new renderables under `apps/api/sentinel_cli/ui/components/`.
2. Accept `width: int`, `theme: ThemePalette`, and `glyphs: GlyphSet | None = None`.
3. Resolve colors strictly through `theme.get("<token>")` and untrusted text through `safe_str` / `safe_text`.
4. Add contrast/snapshot/hostile-input coverage in `apps/api/app/tests/test_sentinel_cli_ui.py`.

## Environment Variables & Flags
- `NO_COLOR`, `FORCE_COLOR`, `CLICOLOR`, `COLORTERM`, `TERM=dumb`, `PAGER`
- `--color auto|always|never`, `--no-banner`, `--no-animation` / `--reduced-motion`, `--no-pager`, `--raw` / `--no-defang`, `--defang`, `--full`, `--exit-code`, `--output table|json|plain`, `--json`, `-q/--quiet`, `--verbose`, `--debug`
