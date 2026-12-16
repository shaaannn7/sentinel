# SENTINEL Web Console Redesign Ledger

Branch: `ui/web-redesign` (branched from `main` at `8252576`)

| ID | Stage / Item | Status | Description | Verification |
| --- | --- | --- | --- | --- |
| W0-01 | Stage 0: Audit & Baseline | `DONE` | Skills inventory, full 63-file `apps/web` codebase audit (`docs/ui/web/AUDIT.md`), baseline `lint` / `type-check` / `test` (`32/32`) / `build` (`14/14` routes, `.next` bundle sizes) / `run_e2e.py` (`1/1`), mathematical WCAG contrast audit, `axe-core` scan (`111/111` views), keyboard pass, and `159` Playwright PNGs under `docs/ui/web/before/` across 6 states × 3 widths | Verified empirically; Checkpoint 0 approved |
| W1-01 | Stage 1: Design system | `DONE` | Dark/Light/System tokens (`src/styles/tokens.css`), `Inter`/`JetBrains Mono` typography & spacing/motion/z-index scale, Tailwind semantic channel mapping, `<Html lang="en">`, extended observable defanging (`security.ts`), `ThemeProvider`, `ToastProvider`, 18 composable UI primitives (`src/components/ui/`), dev-only `/_design` gallery (404 in production), and `docs/ui/web/DESIGN.md` | `lint` 0 errors; `type-check` 0 errors; `vitest` 14 files / 56 tests passed (7 WCAG AA contrast tests); `next build` 14 static + `/_design` dynamic; `run_e2e.py` 1/1 passed; `/_design` `axe-core` 0 violations across Dark & Light × 3 viewports; `docs/ui/web/after-stage-1/` (15 PNGs) |
