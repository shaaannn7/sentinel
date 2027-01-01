# Gmail Integration Implementation & Security Ledger

Branch: `feat/gmail-integration` (branched from `ui/terminal-redesign` @ `96c72db`)

## Stage 0 — Architecture & Skill Inventory (Approved at Checkpoint 0)
- **Design spec**: [`docs/integrations/gmail-design.md`](./gmail-design.md)
- **Approved boundaries**:
  - CLI-first implementation under `apps/api/app/integrations/gmail/` and `apps/api/sentinel_cli/commands/gmail_cmd.py`.
  - Existing analysis engine, parser, scorer, and server connector (`apps/api/app/services/connectors/gmail.py`) left unmodified.
  - Zero new required base runtime dependencies (`httpx==0.28.1` + Python stdlib; optional OS `keyring` with `0600` file fallback and one-time notice).
  - No OAuth tokens stored in SQLite (`SENTINEL_DB_PATH`).
  - Opt-in `--exit-code` (`0`/`2`/`3`) reserved for `sentinel gmail scan` (Stage 2).
- **Local skill availability**:
  - Present (12/14): `semgrep-rule-creator`, `differential-review`, `variant-analysis`, `supply-chain-risk-auditor`, `fp-check`, `attacking-oauth-oidc`, `attacking-jwt`, `exploiting-ssrf`, `testing-web-applications`, `testing-apis`, `reporting-security-findings`, `bug-reaper`.
  - Missing (2/14): `insecure-defaults`, `static-analysis` -> mitigated via manual insecure-defaults checklist, AST/regex scan, and targeted unit/adversarial tests. (`ruff` and `mypy` binaries are also absent in container Python 3.14; syntax, `<=120` char width, and `E/F/B/S` rules verified via script and manual review.)

## Stage 1 — OAuth 2.0 PKCE, Credential Store, & CLI Commands

### Files Added / Modified
- `apps/api/app/integrations/__init__.py`
- `apps/api/app/integrations/gmail/__init__.py`
- `apps/api/app/integrations/gmail/config.py` (endpoint validation, strict SSRF allowlist + loopback override warning, client credential loader with symlink & `0600` enforcement, secret suffix masking)
- `apps/api/app/integrations/gmail/token_store.py` (`keyring` + `0700`/`0600` atomic file fallback, one-time fallback notice flag, metadata-only index without tokens, `fcntl` per-account lock)
- `apps/api/app/integrations/gmail/oauth.py` (PKCE S256, strictly `gmail.readonly` scope validation & downscope rejection, single-use `127.0.0.1` callback listener, single-flight token refresh lock, `invalid_grant` handling, POST `/revoke` form-body revocation)
- `apps/api/sentinel_cli/commands/gmail_cmd.py` (`connect`, `status`, `disconnect`)
- `apps/api/sentinel_cli/main.py` & `apps/api/sentinel_cli/commands/completion.py` (`gmail` subcommands & shell completion registration)
- `apps/api/app/tests/fakes/{__init__.py,gmail_fake.py}` (local `127.0.0.1` fake OAuth + Gmail REST server)
- `apps/api/app/tests/test_gmail_cli_oauth.py` (24 unit, adversarial OAuth/loopback, and CLI canary leak tests)

### Security Review, Bugs Found & `fp-check` Triage
1. **Fixed — 80-column URL wrapping on `--no-browser`**: Rich `err_console.print` inserted newlines into long authorization URLs. Fixed in `gmail_cmd.py` by writing the raw URL cleanly via `sys.stderr.write`, plus adding a fallback URL print when `webbrowser.open()` fails (`on_browser_failed`).
2. **Fixed — Missing single-flight lock on concurrent token refresh**: `get_valid_access_token` now acquires a per-account lock and re-reads stored credentials before refreshing, preventing duplicate `/token` refresh calls under concurrency.
3. **Fixed — Loopback listener CSRF / shutdown hardening**:
   - Listener now verifies `state` via `hmac.compare_digest` *before* marking `consumed=True` (rejecting single stray/CSRF probes with `400` + `Cache-Control: no-store` + CSP `default-src 'none'`, aborting after 5 invalid probes).
   - Worker thread is joined prior to `server_close()` on shutdown.
4. **Fixed — Dangling symlink & thread-safe temp file writes**:
   - Checked `Path.is_symlink()` before `Path.exists()` in `config.py` and `token_store.py`.
   - Added `threading.get_ident()` to `_write_secure_json` temp filenames with error-path cleanup.
5. **Tightened — Endpoint allowlist on `GOOGLE_OAUTH_BASE` override**:
   - Removed unnecessary cross-host fallback in `config.py` so non-loopback `auth_base` strictly accepts `accounts.google.com`.
6. **Variant scan across existing codebase**:
   - Confirmed `follow_redirects=False` consistently used in `connectors/base.py:120`, `outbound/http_client.py:64`, and `integrations/gmail/oauth.py:238`.
   - Observed `services/connectors/gmail.py:188` inspects `resp.text.lower()` locally without logging response text; untouched outside Stage 1 scope.
7. **Canary leak test**:
   - Executed CLI `connect --no-browser` -> `status --check` -> `disconnect --purge` & failing `/revoke` against `FakeGmailServer` using `CANARY_*` access, refresh, and client secrets; confirmed zero leaks in stdout, stderr, metadata JSON, Python logs, and SQLite DB.

### Known Blockers & Unverified Paths
- **Real Google Cloud OAuth consent screen & live Gmail API calls**: Blocked offline without owner Google Desktop OAuth credentials and interactive browser authorization. Local behavior is verified end-to-end against `FakeGmailServer` over real loopback HTTP sockets (`127.0.0.1`).

---

## Stage 2 — Read-Only Gmail API Client, Migration, & `sentinel gmail scan`

### Files Added / Modified
- `apps/api/app/models/gmail.py` (`GmailAccount` ORM model — zero tokens stored)
- `apps/api/app/models/investigation.py` (`source` default `"upload"`, `gmail_account_id`, `gmail_message_id`, `gmail_thread_id`, `gmail_label_ids`, `gmail_internal_date`, partial unique index `uq_investigations_gmail_account_msg`)
- `apps/api/app/db/{base.py,tenant.py,session.py}` (`GMAIL_TENANT_TABLES` registered in `ALL_TENANT_OWNED_TABLES`, SQLite local schema forward-upgrade)
- `apps/api/alembic/versions/20261213_0007_gmail_cli_accounts.py` (reversible migration `20261213_gmail_cli` from `20261207_phase7`, tested on empty & populated DB + downgrade)
- `apps/api/app/integrations/gmail/{__init__.py,client.py}` (`GmailReadOnlyClient` enforcing HTTP `GET` + exact read-only regex allowlist + reserved write-segment blocklist, `decode_gmail_raw` with strict base64url `validate=True` & pre-decode size cap, `401` refresh retry, `429`/`403` rate-limit backoff)
- `apps/api/app/integrations/gmail/scan.py` (query/label/`--spam`/`--since`/`--limit<=500` builder, `--dry-run`, `--force` & deduplication, preflight `sizeEstimate` vs `MAX_UPLOAD_SIZE`, bounded 4-worker fetch, `STORE_RAW_EMAIL` enforcement, per-message commits feeding `parse_email` + `create_investigation_records`, per-account lock)
- `apps/api/sentinel_cli/{main.py,commands/gmail_cmd.py}` (`sentinel gmail scan` flags, DB sync in `connect`/`status`/`disconnect --purge`, safe rendering via `safe_markup`/`safe_str`/`verdict_symbol_and_style`)
- `apps/api/app/tests/fakes/gmail_fake.py` & `apps/api/app/tests/test_gmail_cli_scan.py` (migration round-trip, read-only guard, resilience, query validation, `analyze` score/verdict parity, pagination, dedup, `--force`, `--dry-run`, `--spam`, `STORE_RAW_EMAIL=False`, partial failures, purge isolation, hostile markup & body canary tests)

### Security Review, Bugs Found & `fp-check` Triage
1. **Fixed — Write action path bypass against `[A-Za-z0-9_-]+` regex**: Paths `/gmail/v1/users/me/messages/send`, `/messages/batchModify`, and `/messages/batchDelete` originally matched the message-ID GET regex because those action verbs contain alphanumeric characters. Added `_FORBIDDEN_MESSAGE_SEGMENTS` enforcement inside both `validate_gmail_message_id` and `validate_readonly_request`.
2. **Fixed — Permissive stdlib `base64.urlsafe_b64decode` ignoring invalid characters**: Python `urlsafe_b64decode` silently strips invalid non-base64 characters (`!`, etc.) unless strict validation is enabled, masking corrupted payloads (`m-bad` decoded instead of failing). Switched `decode_gmail_raw` to `base64.b64decode(..., altchars=b"-_", validate=True)`.
3. **Fixed — Local function shadow in CLI handler**: `gmail_cmd.py` defined `def run_gmail_scan` masking imported `scan.run_gmail_scan`; aliased import as `execute_gmail_scan`.
4. **Confirmed — Pipeline & DB invariants**: Zero write/modify HTTP methods anywhere in `client.py`, `follow_redirects=False` maintained across client & OAuth, existing `analyze`/`inbox`/upload rows unaffected (`source="upload"`), and `disconnect --purge` removes only linked Gmail investigations while preserving manual uploads.

---

## Stage 3 — Incremental History Sync, Backoff, Resume, & Locking

### Files Added / Modified
- `apps/api/app/integrations/gmail/client.py` (`GmailHistoryMessage` carrying message labels in `GmailHistoryPage`, RFC 7231 HTTP-date + numeric `Retry-After` parsing)
- `apps/api/app/integrations/gmail/scan.py` (`_collect_history_candidate_ids` via `users.history.list`, HTTP `404` expired-cursor fallback to full query scan, cursor safety discipline holding `history_id` when transient failures or `--limit` truncation occur or when filtered `--query`/`--since` runs, `retryable` vs permanent failure separation, `resumable_pending` reporting)
- `apps/api/sentinel_cli/commands/gmail_cmd.py` (added `sync_mode`, `history_fallback_reason`, `cursor_advanced`, `resumable_pending`, `transient_failed`, and `retryable` fields in CLI/JSON outputs plus resume/fallback notices)
- `apps/api/app/tests/fakes/gmail_fake.py` (`labelId` & `nextPageToken` pagination in `_handle_history`, `per_message_errors` fault injection)
- `apps/api/app/tests/test_gmail_cli_resilience.py` (incremental history sync, filter cursor isolation, limit truncation + resume, `404` fallback, HTTP-date/numeric `Retry-After` & `429` exhaustion resume, mid-scan interruption resume, concurrent `flock` lock conflict, `invalid_grant` mid-scan abort)

### Reliability & Correctness Bugs Caught & Fixed in Stage 3
1. **Fixed — Premature `history_id` cursor write before scanning finished**: Previously `scan.py` stored `profile.history_id` onto `gmail_accounts.history_id` immediately upon `get_profile()`, which caused a dry-run, filtered query scan, or mid-batch failure/interruption to lose the baseline cursor for unanalyzed messages. Cursor updates now occur ONLY post-batch on clean completion of unfiltered scans (`transient_failed_count == 0 and not truncated_by_limit`).
2. **Fixed — Preserving cursor across partial failures and `--limit` caps**: Rate-limit exhaustion (`GmailRateLimitError`), network timeouts, or `--limit` truncation now set `resumable_pending=True` and hold `history_id` unchanged so rerunning resumes cleanly via DB deduplication without missing messages.

---

## Stage 4 — Findings Output, Filtering, Exit Codes, & Safe Rendering

### Files Added / Modified
- `apps/api/sentinel_cli/commands/gmail_cmd.py`:
  - Severity-ranked `Findings` / `Threat findings` display (`MALICIOUS` -> `SUSPICIOUS` -> `BENIGN` by descending score), dedicated `Failed items` section with `(retryable)` / `(skipped)` tags, and `sentinel view` / `--only-threats --json` action hints.
  - Real-time human-readable stage progress (`Checking message metadata`, `Fetching raw RFC 822 messages`, `Analyzing messages locally`).
  - Safe untrusted text ordering (`_format_untrusted_markup`: strip ANSI/control/bidi chars and defang URLs BEFORE truncation, then `rich.markup.escape` AFTER truncation so truncation cannot split backslash escapes or lose display space to ESC sequences).
  - Clear AI/TI disclosure notices for both mock (`no message data left this machine`) and active external providers.
- `apps/api/app/tests/test_gmail_cli_outputs.py` (severity ordering, live progress counts, `--only-threats` across table/plain/JSON, `--exit-code` matrix `0`/`1`/`2`/`3` vs default `0`, hostile OSC/CSI/bidi/zero-width/Rich/XSS HTML export safety, and AI/TI disclosure verification).

### Display & Rendering Bugs Caught & Fixed in Stage 4
1. **Fixed — Truncate/escape ordering hazard**: Fixed `safe_markup(truncate_text(...))` in `gmail_cmd.py` to strip control sequences and defang URLs BEFORE truncating, and run `rich.markup.escape` LAST so long control sequences cannot exhaust subject width and truncation never splits Rich escape backslashes.
2. **Fixed — Rich tag parsing on `[retryable]` status label**: Changed `[retryable]`/`[skipped]` in formatted error line to `(retryable)`/`(skipped)` so Rich renders them literally inside error-styled strings.

---

## Stage 5 — Security Hardening, Secret Scanning, Deprecation, & Documentation

### Files Added / Modified
- `apps/api/sentinel_cli/main.py` & `apps/api/cli.py`: added `sentinel gmail` CLI epilog examples + exit code table and deprecated `inbox --provider gmail` with a warning pointing to `sentinel gmail connect` while keeping `inbox` functional.
- `.gitignore`, `.pre-commit-config.yaml`, `.gitleaks.toml`, `.env.example`: ignored local `gmail_client.json` / `gmail_tokens.json` / `.gmail_*.lock`, blocked committing Gmail OAuth JSONs via pre-commit hook, added custom Gitleaks rules (`GOCSPX-`, `ya29.*`, `1//*`, Desktop `installed` JSON) with tight synthetic allowlists, and documented optional `GMAIL_CLIENT_ID` / `GMAIL_CLIENT_SECRET`.
- `apps/api/app/integrations/gmail/config.py`: hardened `_validate_base_url` to wrap malformed bracketed IPv6 `urlsplit` `ValueError`s into `GmailConfigError` and forbid non-443 ports or custom path prefixes on official Google hosts.
- `apps/api/sentinel_cli/commands/gmail_cmd.py`: wrapped remaining exception, warning, history cursor, and `external_id` console/table interpolations with `safe_markup(..., defang=False)`.
- `apps/api/app/tests/test_gmail_cli_security.py`: verified loopback-only HTTP contact invariant (`{"127.0.0.1"}` with external body URLs un-fetched), SSRF bypass blocks, `302` redirect refusal, static AST invariants, zero body-canary leaks in logs/HTML exports, and `inbox --provider gmail` deprecation parity (`11` tests).
- `.semgrep/*.yaml` & `.semgrep/*.py` & `.github/workflows/ci.yml`: committed the 5 custom Gmail Semgrep rules + paired `# ruleid:`/`# ok:` test suites and wired the `semgrep-gmail` CI gate (`5/5` rule tests passing, `0` findings on `10` targets).
- `docs/integrations/gmail.md`, `docs/integrations/GMAIL_SECURITY_REVIEW.md`, `README.md`, `docs/security/threat-model.md`, `mkdocs.yml`: full operator setup guide (with Google Cloud Console walkthrough, query recipes, troubleshooting, Enterprise/API mode follow-up design note, and blocked live manual checklist), complete Skills Matrix + `fp-check` security audit report, threat model update, and navigation links.

### Security Findings & Triage Summary in Stage 5
1. **Fixed (`config.py`)**: Malformed bracketed IPv6 override `http://[::1]:8080@evil.example.net` raised uncaught `ValueError` in `urllib.parse.urlsplit`; now wrapped in `GmailConfigError`, and official Google hosts forbid custom ports/paths.
2. **Fixed (`gmail_cmd.py`)**: Remaining exception/warning/cursor strings switched from `safe_str` / raw interpolation to `safe_markup(..., defang=False)`.
3. **Fixed (`.gitleaks.toml`)**: Anchored `google-oauth-refresh-token` via delimiter/start group (`secretGroup = 1`) to stop matching `.eml` corpus base64 payloads, and allowlisted strictly the 5 synthetic Stage 1 fixture tokens while confirming positive leak detection on realistic `GOCSPX-`/`ya29.`/`1//`/Desktop JSON secrets.
4. **Triaged & Resolved Confirmed UI Variants (Follow-Up)**: Initially documented pre-existing `safe_str` Rich-markup variants in `report.py` and `explain_cmd.py` without modifying them; per owner follow-up approval, added `safe_truncated_markup` in `sentinel_cli/ui/layout.py`, escaped all Rich markup sinks in `report.py` (with `Text` layout on `Why` lines) and `explain_cmd.py`, and verified with two new adversarial tests in `test_sentinel_cli_ui.py` (`123 passed` across 16 test modules).

