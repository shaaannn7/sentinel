# SENTINEL Web Console — Design System (`DESIGN.md`)

## 1. Visual Direction

SENTINEL is a calm, precise, evidence-first workspace for SOC analysts who triage reported emails. Every screen answers three questions within three seconds: **what needs attention, how serious is it, and why.**

- **Theme Defaults:** Dark by default (`#0B0F14` surface), paired with an equal-contrast light theme (`#F8FAFC` surface) and a `System` option driven by `@media (prefers-color-scheme: light)` with zero inline scripts or CSP relaxation.
- **Neutral Discipline (90–95% Neutral):** Surfaces, cards, tables, and chrome stay calm slate/obsidian. Decorative grid textures, pulsing beacons, radial glow blobs, `//` pseudo-terminal prefixes, and `01 // ...` section headers are retired.
- **Single Interactive Accent:** Cobalt sky blue (`#60A5FA` dark / `#1D4ED8` light) is reserved for links, primary CTAs, active indicators, and keyboard focus rings (`#7DD3FC` dark / `#1D4ED8` light). Using blue instead of mint-green prevents interactive accents from colliding visually with `✓ BENIGN` / `PASS` states.
- **Reserved Verdict & Status Colors:** Red (`MALICIOUS`), orange (`PHISHING`), amber (`SUSPICIOUS` / `WARNING`), and green (`BENIGN` / `PASS`) are reserved exclusively for threat verdicts, auth evaluations, and status feedback—always paired with a symbol or icon and text label, never color alone.
- **Alignment with Terminal UI:** Web verdict badges share SENTINEL CLI's symbols and terminology (`▲ MALICIOUS`, `● SUSPICIOUS`, `✓ BENIGN`, `? UNKNOWN`).

---

## 2. Design Tokens (`src/styles/tokens.css`)

All components reference semantic CSS variables exposed through `tailwind.config.js` (including `rgb(... / <alpha-value>)` channel tokens so opacity modifiers work consistently across dark and light modes). Raw hex values and arbitrary `<12px` text classes are forbidden in `src/components/ui/` and enforced by automated Vitest checks.

### 2.1 Surfaces, Borders & Text Hierarchy (with Measured WCAG 2.2 AA Contrast)

| Token | Dark Value | Light Value | Primary Use & Measured Contrast |
| --- | --- | --- | --- |
| `--bg-surface` | `#0B0F14` | `#F8FAFC` | Application canvas |
| `--bg-surface-raised` | `#121821` | `#FFFFFF` | Cards, sidebar, sticky top bar, table container |
| `--bg-surface-elevated` | `#192230` | `#F1F5F9` | Active rows, table headers, tooltips, segmented pills |
| `--bg-surface-inset` | `#080B0F` | `#E2E8F0` | Form inputs, code blocks, meter tracks |
| `--border-subtle` | `#243040` | `#E2E8F0` | Card edges, table row dividers |
| `--border-default` | `#334155` | `#CBD5E1` | Header hairlines, popover borders |
| `--border-control` | `#64748B` | `#64748B` | Input/button/checkbox boundaries (**3.74:1** dark, **4.76:1** light vs raised surface — passes 3:1 AA UI boundary) |
| `--border-strong` | `#7B8EA8` | `#475569` | Hover/active control borders |
| `--text-primary` | `#F1F5F9` | `#0F172A` | Headings, primary values (**17.54:1** dark, **17.06:1** light on surface) |
| `--text-secondary` | `#B8C4D4` | `#334155` | Body prose, metadata (**10.09:1** dark, **10.35:1** light on raised) |
| `--text-muted` | `#94A3B8` | `#475569` | Secondary labels >= 12px (**6.24:1** dark, **6.92:1** light even on elevated surface) |
| `--accent` | `#60A5FA` | `#1D4ED8` | Links, active states, primary CTA fill (**7.01:1** dark, **6.70:1** light on raised) |
| `--accent-hover` | `#93C5FD` | `#1E40AF` | Interactive hover state |
| `--accent-fg` | `#071324` | `#FFFFFF` | Text on solid `--accent` fill (**7.32:1** dark, **6.70:1** light) |
| `--focus-ring` | `#7DD3FC` | `#1D4ED8` | 2px `:focus-visible` outline (**10.69:1** dark, **6.70:1** light) |

### 2.2 Verdict & Status Tokens

| Verdict / Status | Symbol | Dark (`fg` / `bg` / `border`) | Dark Ratio | Light (`fg` / `bg` / `border`) | Light Ratio |
| --- | --- | --- | ---: | --- | ---: |
| `verdict.malicious` | `▲` | `#FCA5A5` / `#321318` / `#B91C1C` | **8.91:1** | `#991B1B` / `#FEE2E2` / `#DC2626` | **6.80:1** |
| `verdict.phishing` | `▲` | `#FDBA74` / `#331B0E` / `#C2410C` | **9.55:1** | `#9A3412` / `#FFEDD5` / `#EA580C` | **6.38:1** |
| `verdict.suspicious` | `●` | `#FCD34D` / `#2E210B` / `#B45309` | **10.88:1** | `#854D0E` / `#FEF3C7` / `#D97706` | **6.15:1** |
| `verdict.benign` | `✓` | `#6EE7B7` / `#0D2920` / `#047857` | **10.17:1** | `#065F46` / `#D1FAE5` / `#059669` | **6.78:1** |
| `verdict.unknown` | `?` | `#CBD5E1` / `#1E293B` / `#475569` | **9.85:1** | `#334155` / `#E2E8F0` / `#64748B` | **8.40:1** |
| `status.info` | Icon | `#93C5FD` / `#10243E` / `#1D4ED8` | **8.67:1** | `#1E40AF` / `#DBEAFE` / `#2563EB` | **7.15:1** |
| `status.success` | Icon | `#6EE7B7` / `#0D2920` / `#047857` | **10.17:1** | `#065F46` / `#D1FAE5` / `#059669` | **6.78:1** |
| `status.warning` | Icon | `#FCD34D` / `#2E210B` / `#B45309` | **10.88:1** | `#854D0E` / `#FEF3C7` / `#D97706` | **6.15:1** |
| `status.error` | Icon | `#FCA5A5` / `#321318` / `#B91C1C` | **8.91:1** | `#991B1B` / `#FEE2E2` / `#DC2626` | **6.80:1** |

### 2.3 Scale, Motion & Z-Index Tokens

| Category | Tokens & Values |
| --- | --- |
| **Typography** | `--font-sans` (`Inter`, system sans) for UI copy & labels; `--font-mono` (`JetBrains Mono`, monospace) strictly for IDs, hashes, IPs, domains, headers & tabular numerals. Scale: `--text-xs` (`12px` floor), `--text-sm` (`14px` body floor), `--text-base` (`16px`), `--text-lg` (`18px`), `--text-xl` (`20px`), `--text-2xl` (`24px`), `--text-3xl` (`30px`). |
| **Spacing** | `--space-1` (`4px`), `--space-2` (`8px`), `--space-3` (`12px`), `--space-4` (`16px`), `--space-5` (`20px`), `--space-6` (`24px`), `--space-8` (`32px`), `--space-12` (`48px`). |
| **Radii** | `--radius-sm` (`6px`), `--radius-md` (`8px`), `--radius-lg` (`12px`), `--radius-full` (`9999px`). |
| **Motion** | `--duration-fast` (`120ms`), `--duration-base` (`180ms`), `--duration-slow` (`300ms`), `--ease-standard` (`cubic-bezier(0.2, 0, 0, 1)`). Global `@media (prefers-reduced-motion: reduce)` and `motion-reduce:*` utilities disable movement. |
| **Z-Index** | `--z-base` (`0`), `--z-sticky` (`20`), `--z-topbar` (`30`), `--z-sidebar` (`40`), `--z-drawer` (`50`), `--z-dialog` (`60`), `--z-tooltip` (`70`), `--z-toast` (`80`). |

---

## 3. Component Usage Notes (`src/components/ui/`)

All Stage 1 primitives use compound composition (`Object.assign`) or explicit variant unions (avoiding boolean prop proliferation). Each primitive is covered in Vitest under `src/components/ui/*.test.tsx`:

- **`VerdictBadge`**: Renders `verdict` (`malicious`, `phishing`, `suspicious`, `benign`, `unknown`) with terminal-matched symbol (`▲`, `●`, `✓`, `?`), text label, and border/background tint. Use everywhere a verdict appears instead of legacy `StatusBadge`/`ThreatBadge`.
- **`ScoreBar`**: Accessible `role="meter"` (`0–100`) with tabular numeric readout and optional deterministic threshold ticks (`35`, `55`, `70`). Respects `prefers-reduced-motion`.
- **`Chip` & `toneFromAuthResult`**: Displays SPF, DKIM, DMARC, and short metadata tags (`pass`, `fail`, `warning`, `neutral`, `info`) with semantic icons.
- **`DataTable`**: Compound semantic `<table>` (`DataTable.{Header,Column,Body,Row,SelectCell,Cell,Empty,Loading}`). Provides sticky `<thead>`, `aria-sort` column triggers, accessible checkbox hit targets (`44×44px` on touch/mobile), horizontal scroll inside a focusable `role="region"`, and keyboard navigation (`j`/`k` row focus, `x` toggle selection, `Enter` activate).
- **`KeyValueList`**: Compound `<dl>` (`KeyValueList.Item`) for forensic metadata pairs; pass `mono` strictly for technical values (IDs, digests, headers).
- **`Page` & `Section`**: `Page.Frame` constrains content width (`default` `1280px`, `narrow` `896px`, `wide` `1440px`); `Page.Header` standardizes `<h1>` + concise sentence description + action slots; `Section` pairs an `aria-labelledby` `<h2>` with optional actions.
- **`Card`**: Compound container (`Card.{Header,Title,Description,Body,Footer}`) using restrained `border-line-subtle` hairlines and supporting an optional `actions` slot on `Card.Header`.
- **`Skeleton`, `SkeletonText`, `SkeletonRows`**: Reserved-height loading placeholders with `motion-reduce:animate-none`.
- **`Banner`**: Inline notice (`info`, `warning`, `error`, `success`) assigning `role="status"` to info/success and `role="alert"` to warning/error.
- **`Dialog`**: Compound modal portal (`Dialog.{Trigger,Content,Header,Title,Description,Footer,Close}`) implementing `role="dialog"`, `aria-modal="true"`, Escape & backdrop dismissal, body scroll lock, Tab focus trapping, and focus restoration to the trigger.
- **`Menu`**: Compound accessible dropdown (`Menu.{Trigger,Content,Item,Separator}`) supporting `ArrowUp`/`ArrowDown`/`Home`/`End`/`Escape` and focus return.
- **`Tooltip`**: Hover + keyboard-focus `role="tooltip"` attached via `aria-describedby` and dismissible with `Escape`.
- **`ToastProvider` / `useToast`**: Non-blocking status/alert toast stack inside `ToastViewport` (`aria-live="polite"`, manual close button >=28px).
- **`CopyButton`**: Clipboard copy button updating accessible label + visual check state without layout shift.
- **`DefangedValue`**: Renders untrusted URLs, IPs, domains, or emails via `defangObservable` (`hxxps://...`, `[.]`, `[at]`), copies only the **defanged** string, and provides a non-link `"Show raw"` / `"Hide raw"` toggle button invoking optional `onRevealRaw` audit hooks. Never renders clickable `<a href>` elements.
- **`RelativeTime`**: Renders `<time dateTime={iso}>` with hydration-safe UTC SSR fallback and an interactive focusable `Tooltip` showing local + UTC timestamps.
- **`KeyboardHint`**: 12px `<kbd>` keycap sequences paired with concise shortcut labels.
- **`ThemeSwitch` & `ThemeProvider`**: Dark / Light / System switcher synced via `useSyncExternalStore` + `data-theme`.

---

## 4. Layout & Breakpoints (`ConsoleFrame`)

`ConsoleFrame` (`src/components/ui/ConsoleFrame.tsx`) defines the standard console page frame refactored into `AppShell` in Stage 2:

1. **Skip Link:** First focusable node (`<a href="#main-content">Skip to main content</a>`) jumping cleanly to `<main id="main-content" tabIndex={-1}>`.
2. **Sticky Top Bar (`h-14` / `56px`):** Fixed/sticky top bar at `z-topbar` (`30`) with generous padding so breadcrumbs and triggers never clip.
3. **Responsive Sidebar:**
   - **Wide Desktop (`xl` >= `1280px`):** `256px` (`w-64`) expanded navigation sidebar with text labels and compact footer menu.
   - **Tablet / Compact Desktop (`md`..`xl`, `768px`–`1279px`):** Collapses automatically to a `64px` (`w-16`) icon rail so content retains readable table width.
   - **Phone (`< 768px`):** Sidebar hides into an `Open navigation menu` button (`44×44px` minimum touch target) opening an `Escape`-closable `role="dialog"` drawer.
4. **Adding a New Page Safely:** Wrap the route in `AppShell` (Stage 2) + `<Page.Frame><Page.Header ... /><Page.Body>...</Page.Body></Page.Frame>`, include `<Head><title>Page Name — SENTINEL</title></Head>`, gate navigation visibility via `hasPermission`, use `DefangedValue` for any IOC/domain/IP/sender string, and verify AA contrast + `axe-core` across dark and light modes.

---

## 5. Motion & View Transitions (Stage 6)

- **React 18.3 Constraint & Progressive Enhancement:** Because `apps/web` is pinned on React `18.3.1` with Next.js 16 Pages Router, React Canary's `<ViewTransition>` component (`vercel-react-view-transitions`) is not used. Instead, [`src/lib/motion/viewTransitions.ts`](../../../apps/web/src/lib/motion/viewTransitions.ts) wraps `document.startViewTransition` behind `supportsViewTransitions()`, `!prefersReducedMotion()`, and a `250ms` failsafe timeout via `withViewTransition()`, alongside `useNewlyArrivedIds` for highlighting newly ingested table rows.
- **Compositor-Only Keyframes:** [`src/styles/globals.css`](../../../apps/web/src/styles/globals.css) restricts UI animations to compositor properties (`opacity`, `transform`) via `sentinel-enter-panel`, `sentinel-tab-panel`, `sentinel-score-fill`, and `sentinel-row-new`. Decorative infinite pulsing (`animate-pulse`, `animate-bounce`) is prohibited on status indicators and route guards.
- **Reduced Motion:** Both `@media (prefers-reduced-motion: reduce)` in `globals.css` (reducing animation/transition durations to `<= 0.01ms` and disabling smooth scroll) and `prefersReducedMotion()` in TypeScript enforce immediate state swaps when users prefer reduced motion.

---

## 6. Keyboard Shortcuts Reference

Shortcuts pause automatically whenever focus is inside an editable `<input>`, `<textarea>`, `<select>`, `[contenteditable]`, or an open modal dialog.

| Scope | Key(s) | Action |
| --- | --- | --- |
| Global | `Ctrl+K` / `Cmd+K` or `/` | Open Command Palette search across investigations & routes |
| Global | `g` then `o` | Navigate to Overview (`/`) |
| Global | `g` then `i` | Navigate to Investigations queue (`/investigations`) |
| Global | `u` | Open Upload Email (`/investigations/new`, role-gated to `investigations:create`) |
| Global | `?` | Open Keyboard Shortcuts dialog |
| Global | `Esc` | Close active dialog, menu, tooltip, or mobile drawer |
| Queue / DataTable | `f` | Focus queue search input (`#filter-mailbox`) |
| Queue / DataTable | `j` / `k` | Move row focus down / up inside the table region |
| Queue / DataTable | `x` | Toggle selection checkbox on focused row |
| Queue / DataTable | `Enter` | Open focused investigation detail view |
