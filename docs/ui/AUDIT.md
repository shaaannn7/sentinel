# Stage 0 Read-Only Terminal UI Audit

**Branch:** `ui/terminal-redesign`  
**Audit Targets:** [`apps/api/cli.py`](../../apps/api/cli.py) (`1,741` lines), [`apps/api/app/watch.py`](../../apps/api/app/watch.py) (`258` lines), [`sentinel`](../../sentinel) (`41` lines), [`apps/api/app/cli.py`](../../apps/api/app/cli.py) (`86` lines)  
**Before Captures:** [`docs/ui/before/`](./before/) (`49` `.txt` + `.svg` + PTY captures across all 5 fixtures, banner sizes/modes, `status`, `list`, `view`, `brain status`, `interactive`, `watch`, and `--help`)  
**Backend Regression Baseline:** `232 passed` (`0` failed, `0` skipped in `30.25s`) via `pytest -q`

---

## 1. Print Function Map, Theme Tokens, Box Styles & Hardcoded Colors

### Printing Functions (`apps/api/cli.py` & `apps/api/app/watch.py`)

| Function | Line(s) | Called By Commands | Stream(s) Used | Theme Keys Used | Hardcoded Colors / Styles | Box Usage |
| --- | --- | --- | --- | --- | --- | --- |
| `save_config` | `195–201` | `config set`, `theme`, `border` | Builtin `print()` (stdout) | None | None | None |
| `get_banner` | `226–260` | `status`, `dashboard`, `interactive`, `clear` | Returned to `console.print` | `primary`, `secondary`, `accent`, `text`, `muted`, `success`, `name` | Inner hardcoded `╔══╗` UTF-8 double frame + `Engine: Online` | `Panel(..., box=get_box())` |
| `verdict_badge` | `263–272` | `status`, `print_investigation_report`, `list_investigations` | Returned to table/panel | `danger`, `warning`, `success`, `muted` | `#ffffff`, `#000000` | None |
| `score_gauge` | `275–298` | `print_investigation_report` | Returned to `overview_table` | `danger`, `warning`, `accent`, `success`, `text` | Raw ASCII/Unicode `█`/`░` | None |
| `show_status_dashboard` | `305–381` | `status`, `dashboard` | `console` (`Progress` + 4 prints -> stdout) | `primary`, `secondary`, `accent`, `success`, `warning`, `danger`, `text`, `muted` | None | `get_box()` on Panel + Table |
| `analyze_file` | `450–483` | `analyze`, `interactive` (`analyze`), `inbox` | `console` (`Progress` -> stdout) | `primary`, `muted` | None | None |
| `print_investigation_report` | `490–713` | `analyze`, `view`, `interactive`, `inbox` | `console` (stdout, 8 Panels/Columns) | `primary`, `secondary`, `accent`, `success`, `warning`, `danger`, `text`, `muted`, `highlight` | `#fff`, `#000`, `dim`, `Syntax(..., theme="monokai")`, invalid Tailwind CSS `#708090 font-mono` (line `673`!) | `get_box()` on EVERY Panel AND nested Table |
| `list_investigations` | `720–779` | `list`, `interactive` (`list`) | `console` (stdout) | `primary`, `accent`, `text`, `muted` | None | `get_box()` |
| `show_themes_showcase` | `786–824` | `themes`, `interactive` (`themes`/`theme`) | `console` (stdout) | Iterates `THEMES` | `#ffffff`, `#00f0ff`, `#00ff66`, `dim` | `get_box()` |
| `handle_config_command` | `827–879` | `config`, `interactive` (`config`) | `console` (stdout even for usage/validation errors) | `primary`, `secondary`, `accent`, `success`, `danger`, `text`, `muted` | None | `get_box()` |
| `handle_brain_command` | `885–991` | `brain`, `interactive` (`brain`) | `console` (stdout) & `err_console` (`972`) | `primary`, `accent`, `success`, `warning`, `danger`, `text`, `muted` | `[bold green]` (`969`) | `get_box()` |
| `run_inbox_command` / helpers | `1037–1247` | `inbox`, `interactive` (`inbox`) | `console`, `console.input`, `err_console` (`1110–1116`), `getpass` | `primary`, `secondary`, `accent`, `success`, `warning`, `danger`, `text`, `muted` | `[bold]` (`1205`) | `get_box()` |
| `run_interactive_mode` | `1254–1402` | default no-args / `interactive` | `console` (`clear`, `input`, stdout errors) | `primary`, `secondary`, `accent`, `warning`, `danger`, `text`, `muted` | None | `get_box()` |
| `_run_brain_download` | `1414–1453` | `brain download` | `console` (`Progress`) & `err_console` (`1441`) | `primary`, `accent`, `success`, `warning`, `danger`, `text`, `muted` | `[bold green]` (`1438`) | `get_box()` |
| `_run_explain_command` | `1459–1564` | `explain`, `interactive` (`explain`) | `console` (`Progress`) & `err_console` (`1469`, `1490`) | `primary`, `accent`, `success`, `warning`, `danger`, `text`, `muted` | None | `get_box()` |
| `main` (CLI error/serve) | `1587–1738` | `analyze` err, `serve` | `err_console` (`1720`), `console` (`1736`) | `primary`, `danger` | None | None |
| `run_watch` / `_handle_new_file` / `_print_watch_*` (`watch.py`) | `62–258` | `watch`, `interactive` (`watch`) | `watch.err_console` (`85`), `watch.console` (stdout) | Passed `theme` or `_default_theme()` | `[bold red]` (`85`), named colors (`cyan`, `bright_cyan`, `white`, `green`, `yellow`, `red`, `bright_black`) | Hardcoded `box.ROUNDED` (`89`, ignores `ACTIVE_CONFIG["box_style"]`) |

Unused theme keys defined across all `THEMES` dicts: `background` and `card_bg` are defined in every palette (`lines 64–163`) but **never referenced anywhere in `cli.py` or `watch.py`**.

---

## 2. Unsanitized / Unescaped Email Content & Runtime Display Bugs

### Rich Markup Injection & Control-Character Exposure Sites

Every email-derived string below is formatted directly via Python f-strings inside Rich `[...]` markup tags without `rich.markup.escape(...)`, `Text`, or ANSI/control-sequence stripping:

| Field / Value | Exact Location(s) | Exposure |
| --- | --- | --- |
| `inv.subject`, `inv.sender`, `inv.summary` | `cli.py:541–542`, `549`, `368`, `761–762` | `[bold red]`/`[/]` injects styles or raises `rich.errors.MarkupError`; ESC/CSI/OSC/BEL/CR passes raw to stdout/PTY |
| `auth.details` (`smtp.mailfrom`, `header.d`, `client-ip`) | `cli.py:590–591` | Unsanitized raw cell values (control seqs, Rich `[...]` if `table` markup active) |
| `f.title`, `f.description`, `f.evidence_refs` | `cli.py:617–620` | Directly formatted inside `f"[dim {t['accent']}]Refs: ...[/]"` and table rows |
| `ind.normalized_value` (raw URLs/domains/IPs) | `cli.py:642` | **Not defanged** (`https://paypa1-example.test/login` printed live, plus raw control/markup sequences) |
| `hop.from_host`, `hop.by_host`, `hop.ip_address`, `hop.timestamp` | `cli.py:656–660` | Formatted directly inside `[...]` markup f-strings in `Tree.add(...)` |
| `att.filename`, `att.mime_type`, `att.sha256` | `cli.py:678` | Unescaped/unsanitized filename & MIME type |
| `audit.agent`, `audit.model`, `audit.validation_status`, `audit.output` | `cli.py:694`, `697` | Unescaped markup strings in `ai_tree.add(...)` |
| IMAP inbox headers (`from_val`, `subject_val`, `date_val`) | `cli.py:1169–1176` | Decoded RFC2047 headers added straight into `Table` without control/markup sanitization |
| Explainer narrative, description, rule description | `cli.py:1508`, `1531`, `1562` | `report.narrative` interpolated directly into `[muted]...[/]` f-string |
| Watch mode filename & explanation (`path.name`, `explanation`) | `watch.py:151`, `160`, `181`, `184` | `path.name` and `explanation` interpolated directly inside `[{t['muted']}]...[/]` markup |

### Critical Runtime Display Crashes Observed Live in Stage 0

1. **`analyze` & `view` crash on ANY email containing attachments (`cli.py:673`):**
   - `att_table.add_column("SHA-256 Checksum", style=f"{t['muted']} font-mono")` passes a CSS class `font-mono` to Rich's `Style` parser -> crashes every time with `rich.errors.MissingStyle: Failed to get style '#708090 font-mono'; unable to parse 'font-mono' as color`. Reproduced directly in [`before/analyze_attachment-risk.txt`](./before/analyze_attachment-risk.txt).
2. **`--export <path.html>` crashes on EVERY invocation (`cli.py:219` vs `707`):**
   - Module-level `console = Console()` leaves `record=False`, so `--export` fails with `Analysis failed: To export console contents set record=True in the constructor or instance` and exit code `1`, writing nothing to disk.

---

## 3. Stdout vs Stderr Violations

- **Spinners & progress bars write to stdout:** `analyze_file` (`cli.py:473`), `show_status_dashboard` (`315`), `handle_brain_command` (`963`), `run_inbox_command` (`1101`), `_run_brain_download` (`1433`), and `_run_explain_command` (`1497`) all pass `console=console` (stdout) instead of `err_console` (stderr), polluting piped output and non-interactive captures.
- **Errors & usage messages write to stdout:** `save_config` (`201` via builtin `print`), `print_investigation_report` (`501`), `handle_config_command` (`852–874`), `handle_brain_command` (`909`, `990`), `run_inbox_command` (`1200–1242`), and `run_interactive_mode` (`1316–1401`) all print error messages to stdout `console`.
- **`watch.py` non-error logs (`watch.py:150`)** print `ERROR` lines to stdout `console`.
- **`--json` suppression is partial:** `--json` avoids banners on `analyze` and `view`, but `analyze_file()` (`468–480`) **still renders the animated Rich `Progress` bar onto stdout BEFORE `print_investigation_report(..., json_output=True)` runs**, corrupting `--json` output on stdout whenever `show_animations=True`!

---

## 4. Import Time & Cold-Start Baseline Measurements

Measured cleanly across 20 cold invocations per command in isolated SQLite temp environments (`TERM=xterm-256color`, Python 3.14.10, `/tmp/sentinel-venv`):

| Command | Median | p95 | Min | Max | vs 200 ms Target |
| --- | ---: | ---: | ---: | ---: | --- |
| `--help` | **864.5 ms** | 904.6 ms | 846.2 ms | 983.8 ms | **4.3x slower** |
| `status --no-banner` | **1,024.5 ms** | 1,130.2 ms | 900.7 ms | 1,145.3 ms | **5.1x slower** |
| `analyze phishing-like.eml --no-banner` | **5,944.2 ms** | 6,677.6 ms | 5,627.2 ms | 6,705.9 ms | Includes ML load (~4.5s) |

Top cumulative import costs measured via `python -X importtime apps/api/cli.py --help`:

| Module Imported at CLI Startup | Cumulative | Self | Root Cause |
| --- | ---: | ---: | --- |
| `app.db.base` | 390.08 ms | 0.42 ms | Eager top-level ORM + model imports (`cli.py:37–38`) |
| `app.db.session` | 328.79 ms | 1.15 ms | Eager SQLAlchemy engine init (`cli.py:39`) |
| `sqlalchemy` | 165.65 ms | 0.73 ms | Pulled before parsing args |
| `app.db.tenant` | 135.58 ms | 0.47 ms | Pulls FastAPI + schemas transitively (`cli.py:40`) |
| `fastapi` / `fastapi.openapi.models` | 135.11 ms / 88.48 ms | 79.76 ms | CLI `--help` imports FastAPI & OpenAPI Pydantic models unnecessarily! |
| `app.core.config` / `pydantic_settings` | 97.82 ms / 91.18 ms | 6.53 ms | Eager settings init at module import |
| `app.services.analysis.orchestrator` | 51.05 ms | 0.90 ms | Eagerly imported on `--help` (defers ML model load until `run()`, which then takes ~4.5s) |

---

## 5. Banner & Layout Failure Modes Across Terminals and Widths

Tested across `COLUMNS ∈ {60, 80, 120, 200}`, `TERM ∈ {xterm-256color, xterm, dumb}`, `NO_COLOR=1`, and real `tmux` (`80x30` PTY):

1. **Doubled border & misaligned right edge (`banner_80.txt`, `banner_120.txt`, `banner_matrix_80.txt`, `banner_tmux_80.txt`):**
   - `get_banner()` embeds a hand-drawn `╔═══...═══╗` box (`len=76`, `cell_len=76`) inside `Panel(Align.center(text), box=get_box())`, producing nested borders (`│ ╔...╗ │`).
   - All 6 block-letter rows inside `text` are **74 cells wide** (`len=74, cell_len=74`) whereas top/bottom borders are **76 cells wide**, and the tagline row (`║ ⚡ Email Threat Detection... ║`) has `len=74, cell_len=75` (`⚡` occupies 2 terminal cells). Every line below the top bar shifts relative to the others (`║ │`, `║   │`, `║  │`).
2. **Broken wrapping at 60 columns (`banner_60.txt`):**
   - The hardcoded 76-col block string overflows a 60-col Panel (`56` inner cols) and wraps mid-line into unreadable half-rows.
3. **`Engine: Online` is hardcoded (`cli.py:258`):**
   - Prints `[green]Online[/]` unconditionally without checking database, schema, or provider health.
4. **Wide column collapse on 80-col tables (`analyze_phishing-like_80.txt`, `list` at 80 cols):**
   - In `print_investigation_report`, fixed widths (`4 + 12 + 34 + 8 = 58`) inside a Panel + Table consume ~78 of 80 columns, shrinking `Description & Evidence Ref` to **2 characters wide (`D… / & / E…`)** and stretching a short 6-finding report to **135 lines**.
   - In `list_investigations` at 80 cols (`list` PTY), fixed columns leave **0 columns** for `Subject` and `Sender` (`│││`).
5. **Rich `TERM=dumb` `(80, 25)` override:**
   - Rich's `Console.size` returns `(80, 25)` whenever `TERM=dumb` unless both `width` and `height` are explicitly fixed — meaning non-TTY/CI shells with `TERM=dumb` ignore `Console(width=120)` unless handled carefully.

---

## 6. WCAG AA Contrast Audit (Threshold `>= 4.5:1`)

Evaluated `154` foreground/background pairs across all `7` themes in `THEMES`: **29 pairs fail WCAG AA (`< 4.5:1`)**, with **every single theme failing at least 3 checks**:

| Theme | Failing Pairs | Examples (Measured Ratio) |
| --- | ---: | --- |
| `nord` (Nordic Frost) | **10** | `muted #4c566a` on `card_bg` (**1.36:1**), on `background` (**1.69:1**); `danger #bf616a` on `card_bg` (**2.46:1**), on `background` (**3.05:1**); `warning` (**3.54:1**), `secondary` (**3.74:1**), `highlight` (**3.55:1**), `#fff` on `danger` (**4.09:1**) |
| `crimson` (Crimson Red Alert) | **4** | `danger #d50000` on `card_bg` (**3.45:1**) & `background` (**3.65:1**); `muted #757575` on `card_bg` (**4.11:1**) & `background` (**4.34:1**) |
| `cyberpunk` (Cyberpunk Neon) | **3** | `#fff` on `danger #ff003c` (**3.95:1**), `#fff` on `muted` (**4.05:1**), `muted` on `card_bg` (**4.40:1**) |
| `matrix` (Matrix Hacker) | **3** | `muted #2e5c38` on `card_bg` (**2.22:1**) & `background` (**2.54:1**); `#fff` on `danger #ff3333` (**3.64:1**) |
| `dracula` (Dracula Gothic) | **3** | `muted #6272a4` on `background` (**3.03:1**) & `card_bg` (**3.48:1**); `#fff` on `danger #ff5555` (**3.14:1**) |
| `tokyo-night` (Tokyo Night) | **3** | `muted #565f89` on `card_bg` (**2.35:1**) & `background` (**2.76:1**); `#fff` on `danger #f7768e` (**2.65:1**) |
| `gold` (Monarch Gold) | **3** | `muted #786c58` on `card_bg` (**3.47:1**) & `background` (**3.78:1**); `#fff` on `danger #ff1744` (**3.85:1**) |

---

## 7. Emoji & Cell-Width Inventory

`cli.py` and `watch.py` contain **21 distinct emojis / Unicode symbols with ambiguous/wide presentation**:

| Symbol | Codepoint(s) | `len()` vs `cell_len()` | Risk |
| --- | --- | --- | --- |
| `🛡️` | `U+1F6E1 U+FE0F` | `2` / `2` (`+` trailing space often `3`) | Variation selector (`FE0F`) renders width 1 in some Linux fonts / `TERM=linux` and width 2 in Rich |
| `⚠️` | `U+26A0 U+FE0F` | `2` / `2` (without VS16 `⚠` is `1`/`1`) | Inconsistent between `cli.py:269` (`⚠️`) and `watch.py:176` (`⚠`) |
| `⚡` | `U+26A1` | `1` / `2` | Directly caused 1-cell border skew in `get_banner()` |
| `🚨`, `✅`, `❓`, `📧`, `🤖`, `🧠`, `📊`, `🔐`, `🌐`, `📦`, `🎨`, `📬`, `🔍`, `📅`, `🎯`, `💾`, `🔗`, `🎣` | Supplementary / BMP pictographs | `1` / `2` | Break alignment on non-UTF-8 locales, `TERM=linux`, `TERM=dumb`, and ASCII box mode; double-width badges wrap inside narrow `14`-col table cells (see `list.txt` `🚨 / MALICIOUS` split!) |
| `⏱`, `☣`, `👁` | BMP symbols without VS16 | `1` / `1` | Terminal fonts often render glyphs 2 columns wide while `wcwidth`/`cell_len` reports `1` |

---

## 8. Verification of Section 2 Statements (Contradictions & Additional Discoveries)

| Prompt Section 2 Claim | Verified Fact |
| --- | --- |
| `cli.py` is ~`1,846` lines | Actual length is **`1,741` lines** ([`apps/api/cli.py`](../../apps/api/cli.py)), plus `258` lines in [`apps/api/app/watch.py`](../../apps/api/app/watch.py) and `86` lines in [`apps/api/app/cli.py`](../../apps/api/app/cli.py) (Phase 9 operational CLI). |
| Default banner showed Matrix Hacker | `DEFAULT_CONFIG["theme"]` in code is **`"cyberpunk"` (`Cyberpunk Neon`)** (`cli.py:175`). Matrix only appears when overridden in `~/.sentinel_config.json`. |
| `_terminal_width()` clamps width (`72–132`) everywhere | `_terminal_width()` exists (`cli.py:301`), but **only one Panel in the entire CLI uses it** (`cli.py:378`); every other panel/table uses raw console width or `expand=True`. |
| Two taglines disagree (`cli.py` vs `"Evidence-first ... modern SOC investigations"`) | Four different taglines exist inside `cli.py`/`banner`, and current [`README.md`](../../README.md) reads `"Evidence-first email threat detection across CLI, FastAPI, and Web Console."` |
| Only heavy sklearn import slows startup | `--help` (`864.5 ms`) and `status` (`1,024.5 ms`) do **not** import `sklearn` yet (`Brain` loads lazily in `orchestrator.run()` adding ~4.5s inside `analyze`); `--help` latency is caused by eager `app.db.base`, `app.db.session`, `sqlalchemy`, `fastapi`, and `pydantic_settings` imports. |
| Undiscovered in Section 2 | (1) `analyze`/`view` **crash** on `attachment-risk.eml` due to CSS `font-mono` in `cli.py:673`; (2) `--export` **always fails** (`record=False` on `Console`); (3) `--json` prints stdout `Progress` spinner frames before JSON unless animations disabled; (4) `status --animate` sleeps a fake `540 ms`. |

---

## 9. Top 5 Worst Problems (Ranked)

1. **Runtime crashes on core workflows:** Attachment reports crash unconditionally (`cli.py:673` `MissingStyle: font-mono`), and `--export` fails unconditionally (`Console(record=False)`), alongside `status` hardcoding fake `Engine: Online` and fake `540 ms` sleeps.
2. **Unsafe unescaped rendering of untrusted email content:** Every email field (`subject`, `sender`, `summary`, `findings`, `indicators`, `hops`, `attachments`, IMAP headers) is printed/interpolated unescaped into Rich markup without terminal control-sequence stripping or URL/IP defanging.
3. **Banner geometry & narrow-width collapse:** Nested border + mixed `74`/`75`/`76`-cell lines break alignment even at 120 cols and shatter at 60 cols; 80-col reports squash finding descriptions to 2 characters (`135` lines) and `list` crushes `Subject`/`Sender` to 0 columns.
4. **Slow eager cold start (`864.5 ms` for `--help`) & corrupted piped/JSON streams:** Eager DB/SQLAlchemy/FastAPI/Pydantic imports stall `--help` by `4.3x`, while `Progress` animations and errors write to `stdout` instead of `stderr` (even before `--json` output).
5. **Accessibility & legibility failures across all 7 themes:** `29 / 154` token pairs fail WCAG AA (`4.5:1`), muted text drops as low as `1.36:1` (`nord`) and `2.22:1` (`matrix`), white badge text fails on danger reds (`6/7` themes), and `21` inconsistent emojis break cell-width alignment and fail without color/UTF-8.
