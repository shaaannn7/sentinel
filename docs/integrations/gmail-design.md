# SENTINEL Gmail CLI Integration — Stage 0 Design Memo

**Status:** Stage 0 Design Memo — Awaiting Checkpoint 0 Approval  
**Branch:** `feat/gmail-integration` (branched from `ui/terminal-redesign` @ `96c72db`)  
**Design Baseline:** Prompt [improved.md](file:///home/shan/Downloads/improved.md) (written against `abd531c`), reconciled with the current codebase.

---

## 1. Skills Inventory (Section 12)

Checked against installed directories `/home/shan/.gemini/antigravity-cli/skills/`, `/home/shan/.gemini/config/skills/`, `.github/skills/`, and `.agents/skills/`:

| Prompt Skill Name | Status | Resolved Path / Equivalent | Planned Use |
| :--- | :--- | :--- | :--- |
| `insecure-defaults` | **Missing** | Manual checklist + `semgrep` / `security-checklist` fallback | Stages 1 & 5: audit OAuth, loopback listener, token storage, permissions (`0600`/`0700`) for fail-open defaults |
| `static-analysis` | **Missing** | Nearest: `semgrep`, `security-scanning-security-sast`, `ruff`, `mypy` | Stage 5: static scan across `app/integrations/gmail/` and `sentinel_cli/commands/gmail_cmd.py` |
| `semgrep-rule-creator` | **Present** | `/home/shan/.gemini/antigravity-cli/skills/semgrep-rule-creator/SKILL.md` | Stage 5: author custom Semgrep rules enforcing `GET`-only Gmail paths, no secret logging, strict TLS, `gmail.readonly`-only scope, and `safe_*` UI escaping |
| `differential-review` | **Present** | `/home/shan/.gemini/antigravity-cli/skills/differential-review/SKILL.md` | Checkpoints 1–5: security-focused diff review against base branch |
| `variant-analysis` | **Present** | `/home/shan/.gemini/antigravity-cli/skills/variant-analysis/SKILL.md` | After every confirmed bug/vuln: scan repo for sibling secret-logging or unsafe markup patterns |
| `supply-chain-risk-auditor` | **Present** | `/home/shan/.gemini/antigravity-cli/skills/supply-chain-risk-auditor/SKILL.md` | Stage 0 & 1: evaluate `httpx` vs Google client libs and optional `keyring` dependency |
| `fp-check` | **Present** | `/home/shan/.gemini/antigravity-cli/skills/fp-check/SKILL.md` | Filter false positives from static/adversarial scans before reporting |
| `attacking-oauth-oidc` | **Present** | `/home/shan/.gemini/antigravity-cli/skills/attacking-oauth-oidc/SKILL.md` | Stage 1: attack local OAuth + PKCE + loopback flow against fake OAuth server |
| `attacking-jwt` | **Present** | `/home/shan/.gemini/antigravity-cli/skills/attacking-jwt/SKILL.md` | Stage 1 reference only (we will not rely on or trust ID tokens; identity comes from `users.getProfile` over `gmail.readonly`) |
| `exploiting-ssrf` | **Present** | `/home/shan/.gemini/antigravity-cli/skills/exploiting-ssrf/SKILL.md` | Stage 5: review `GMAIL_API_BASE`, `GOOGLE_OAUTH_BASE`, proxy bypass, redirect disabling, and ensure no message URL is ever fetched |
| `testing-web-applications` (`mukul975 Web Application Security skills`) | **Present** (`testing-web-applications`) | `/home/shan/.gemini/antigravity-cli/skills/testing-web-applications/SKILL.md` (`mukul975` alias not separately named; `web-security-testing` also present) | Stages 1 & 5: test local loopback HTTP callback server (bind address `127.0.0.1`, single-use shutdown, timeout, malformed inputs) |
| `testing-apis` (`mukul975 API Security skills`) | **Present** (`testing-apis`) | `/home/shan/.gemini/antigravity-cli/skills/testing-apis/SKILL.md` (API routes skipped unless API mode is built) | Stage 5 (only if API mode is approved; deferred per design below) |
| `reporting-security-findings` | **Present** | `/home/shan/.gemini/antigravity-cli/skills/reporting-security-findings/SKILL.md` | Stage 5: structure `docs/integrations/GMAIL_SECURITY_REVIEW.md` |
| `bug-reaper` | **Present** | `/home/shan/.gemini/antigravity-cli/skills/bug-reaper/SKILL.md` | Stage 5: adversarial bug-hunting pass followed by `fp-check` |

**Skills not applicable (skipped):** mobile/React/frontend-UI skills (`burpsuite-project-parser`, `exploiting-deserialization`, `exploiting-xxe`, `attacking-graphql`, Android/Expo/React). Existing terminal UI conventions (`sentinel_cli/ui/*`) will be reused directly.

---

## 2. Prompt Assumptions vs. Current Codebase (`96c72db`)

Several major changes landed between `abd531c` and current `HEAD` (`96c72db`):

1. **CLI was redesigned under `apps/api/sentinel_cli/` (not `apps/api/cli.py`).**
   - `./sentinel` launches `apps/api/cli.py:main()`, which immediately delegates to `sentinel_cli.main:main()`.
   - `sentinel_cli/main.py` owns `KNOWN_COMMANDS`, `build_parser()`, and command dispatch; `cli.py` is kept only as a legacy fallback (`cli.legacy_main`) for `serve` and `inbox`.
   - Rich sanitization (`strip_control_chars`, `defang_text`, `safe_str`, `safe_markup`, `safe_text`, `safe_html`) already exists in `apps/api/sentinel_cli/ui/safe.py`, alongside WCAG AA themes (`theme.py`), sub-cell verdict cards (`verdict_card.py`), and `PipelineProgress` (`spinner.py`).
   - **Design impact:** Register `gmail` inside `sentinel_cli/main.py` (`sentinel_cli/commands/gmail_cmd.py`), reuse `sentinel_cli/ui/*` components and `verdict_exit_code()` from `sentinel_cli/commands/report.py`, and deprecate only `IMAP_PRESETS["gmail"]` + Gmail tip in legacy `apps/api/cli.py`.
2. **A server-side Gmail Workspace REST connector already exists.**
   - `apps/api/app/services/connectors/gmail.py` already implements a read-only (`gmail.readonly`) REST connector supporting Service Account DWD RS256 and OAuth `refresh_token`, `historyId` incremental sync with `404` fallback, `429`/`403` quota backoff, and `base64url` decoding.
   - `apps/api/app/models/connector.py` already defines `MailConnector` and `IngestedMessage` (with tenant-scoped deduplication and Alembic migration `20261206_0004_mail_connectors.py`).
   - `apps/api/app/tests/test_gmail_connector.py` already contains a local `ThreadingHTTPServer` fake Google OAuth + Gmail REST server (`_fake_gmail_server`).
   - **Design impact:** Do not break or alter `app/services/connectors/gmail.py` or server connector routes. Keep the new user-owned interactive CLI integration cleanly separated under `app/integrations/gmail/` so solo analysts can connect with zero database admin setup (`CONNECTORS_ENABLED=false` and no `CREDENTIALS_MASTER_KEY` required), while sharing `parse_email`, `create_investigation_records`, and `LocalArtifactStorage`.
3. **Alembic migration head is now `20261207_phase7` (8 migrations applied).**
   - New migration must chain cleanly from `down_revision = "20261207_phase7"` (`20261207_0006_phase7_rule_ids_and_ai_toggle.py`), **and** `sentinel_cli/db.py` (`ensure_cli_db()` -> `ensure_local_schema()`) must stay compatible for local zero-config SQLite CLI runs.
4. **Python environment & locked deps (`apps/api/requirements.lock`).**
   - `httpx==0.28.1` and `cryptography==51.0.1` are already hash-pinned in `requirements.lock`. Neither `keyring` nor Google client libraries are currently installed or pinned.

---

## 3. Architectural Decision: `httpx` vs. Google Client Libraries

Evaluated using the `supply-chain-risk-auditor` criteria:

* **Decision:** Use **`httpx` (already pinned) + standard library (`urllib.parse`, `http.server`, `hashlib`, `secrets`, `base64`, `concurrent.futures`)** for Gmail OAuth PKCE and Gmail REST calls, with zero new required base dependencies.
* **Why not `google-api-python-client` + `google-auth-oauthlib` + `google-auth-httplib2`:**
  1. **Large dependency surface:** Pulls ~15+ transitive packages (`httplib2`, `google-api-core`, `googleapis-common-protos`, `uritemplate`, `oauthlib`, `requests-oauthlib`, `requests`, `pyasn1`, etc.) into a security tool whose existing `requirements.lock` is hash-pinned and minimal.
  2. **Broad API surface vs. hard read-only invariant:** Google's Discovery-based client dynamically constructs resources covering mutable endpoints (`messages.send`, `messages.modify`, `messages.trash`, `messages.delete`). With `httpx`, our `GmailReadOnlyClient` holds a single `_request_get()` choke point that asserts `method == "GET"` and matches every request path against 4 exact allowlisted patterns. Any attempt to issue non-`GET` or non-allowlisted paths fails in code and is trivial to enforce with a Semgrep rule and unit test.
  3. **SSRF & redirect hardening:** With `httpx.Client(follow_redirects=False)`, we mirror `app/services/connectors/base.py` so bearer tokens can never leak across redirects and proxy env vars are ignored on loopback fakes.
* **Token Storage Dependency (`keyring`):** Probe `import keyring` dynamically at runtime as an optional enhancement (not a required base dependency); if unavailable or headless (D-Bus / SecretService absent), automatically fall back to a `0600` JSON file inside a `0700` directory (`~/.config/sentinel/gmail_tokens.json` or `XDG_CONFIG_HOME`) with an explicit one-time warning. Assess `keyring` supply-chain risk before documenting an optional `[gmail]` extra in Stage 1.

---

## 4. Proposed Module Layout

```text
apps/api/
├── app/
│   ├── integrations/
│   │   └── gmail/
│   │       ├── __init__.py
│   │       ├── config.py        # Resolve GMAIL_CLIENT_ID / SECRET, GMAIL_API_BASE, GOOGLE_OAUTH_BASE + explicit override SSRF/warning gate
│   │       ├── oauth.py         # PKCE (S256), state CSRF, single-request 127.0.0.1 loopback server, --no-browser URL mode, refresh & revoke
│   │       ├── token_store.py   # Keyring optional backend + 0700/0600 JSON fallback, masked token display, canary-safe helpers, per-account scan lock
│   │       ├── client.py        # Strict GET-only + allowlisted-path Gmail REST client (httpx, follow_redirects=False), backoff (429/403), ThreadPoolExecutor(4)
│   │       └── scan.py          # Query/label/--spam/--since/--limit<=500, --dry-run, historyId incremental sync + 404 fallback, dedup & resume, feeds parse_email + orchestrator
│   ├── models/
│   │   ├── gmail.py             # GmailAccount ORM model
│   │   └── investigation.py     # Add nullable source/gmail_* metadata columns (`source` defaults to "upload")
│   └── tests/
│       ├── fakes/
│       │   └── gmail_fake.py    # Configurable fake OAuth + Gmail REST server (HTTP loopback, error/quota/history-404/huge/malformed fault injection)
│       ├── test_gmail_cli_oauth.py
│       ├── test_gmail_cli_scan.py
│       └── test_gmail_cli_security.py
├── alembic/versions/
│   └── 20261213_0007_gmail_cli_accounts.py  # down_revision = "20261207_phase7"
└── sentinel_cli/
    └── commands/
        └── gmail_cmd.py         # `sentinel gmail connect | status | scan | disconnect`, reuses sentinel_cli/ui/* safe rendering
```

### API Mode Decision (Section 7.9)
Implement the **CLI integration first** across Stages 1–5 and write a short follow-up design note for API-mode OAuth onboarding (`admin`-only connect + `analyst`-only scan + encrypted DB token storage), rather than adding new unverified API OAuth routes prematurely when tenant `MailConnector` (`connector_type="gmail"`) already exists for headless admin deployments.

---

## 5. HTTP Read-Only Allowlist & Endpoint Constraints

All mailbox traffic goes exclusively through `GmailReadOnlyClient._get(path, params=...)`:

| Allowed Method | Exact Path Regex (relative to `GMAIL_API_BASE`) | Purpose |
| :--- | :--- | :--- |
| `GET` | `^/gmail/v1/users/me/profile$` | Fetch authenticated email address & baseline `historyId` |
| `GET` | `^/gmail/v1/users/me/messages$` | List message IDs (`q`, `labelIds`, `includeSpamTrash`, `maxResults`, `pageToken`) |
| `GET` | `^/gmail/v1/users/me/messages/[A-Za-z0-9_-]+$` | Fetch single message (`format=minimal` for metadata/size/date or `format=raw` for RFC 822 bytes) |
| `GET` | `^/gmail/v1/users/me/history$` | Incremental sync (`startHistoryId`, `historyTypes=messageAdded`, `labelId`, `pageToken`) |

OAuth lifecycle calls use only fixed endpoints under `GOOGLE_OAUTH_BASE` (`accounts.google.com` auth URL, `oauth2.googleapis.com/token` for code/refresh POST, `oauth2.googleapis.com/revoke` for disconnect POST). Production enforces `https://` and exact hostnames (`accounts.google.com`, `oauth2.googleapis.com`, `gmail.googleapis.com`); overriding via `GMAIL_API_BASE` / `GOOGLE_OAUTH_BASE` requires explicit env opt-in, restricts non-HTTPS strictly to loopback `127.0.0.1` / `localhost` for tests, and logs a warning. No URL extracted from an email body or header is ever requested.

---

## 6. Data Model & Migration Plan

New Alembic revision (`down_revision = "20261207_phase7"`):

1. **`gmail_accounts` table** (zero tokens stored):
   - `id` (`String(36)`, PK)
   - `email` (`String(320)`, unique, nullable=False, indexed)
   - `granted_scope` (`String(512)`, nullable=False)
   - `history_id` (`String(64)`, nullable=True)
   - `last_scan_at` (`DateTime(timezone=True)`, nullable=True)
   - `created_at` (`DateTime(timezone=True)`, nullable=False)
   - `updated_at` (`DateTime(timezone=True)`, nullable=False)
2. **`investigations` table additions** (backward-compatible for existing rows and uploads):
   - `source` (`String(32)`, nullable=False, server_default=`"upload"`, indexed) — values: `"upload"`, `"watch"`, `"gmail"`, `"connector"`
   - `gmail_account_id` (`String(36)`, `ForeignKey("gmail_accounts.id", ondelete="SET NULL")`, nullable=True, indexed)
   - `gmail_message_id` (`String(128)`, nullable=True, indexed)
   - `gmail_thread_id` (`String(128)`, nullable=True, indexed)
   - `gmail_label_ids` (`JSON`, nullable=True)
   - `gmail_internal_date` (`DateTime(timezone=True)`, nullable=True)
   - Unique index `uq_investigations_gmail_account_msg` on `(gmail_account_id, gmail_message_id)` (partial index `WHERE gmail_account_id IS NOT NULL AND gmail_message_id IS NOT NULL` on SQLite/PostgreSQL; NULLs remain distinct in both PostgreSQL and SQLite).
3. Also update `apps/api/app/db/session.py` (`ensure_local_schema_for_engine`) so local SQLite CLI users without manual `alembic upgrade` get matching columns cleanly, while testing the Alembic upgrade/downgrade directly on empty and populated DBs.

---

## 7. CLI Surface & Safe Rendering Plan

Register `gmail` subcommand in `apps/api/sentinel_cli/main.py`:

* `sentinel gmail connect [--no-browser] [--timeout 120]`
  - Prints explicit consent & privacy summary (read-only scope, local analysis, third-party AI/TI disclosure).
  - Runs PKCE S256 + random `state` loopback listener on `127.0.0.1:0` (single callback, short timeout), opens browser unless `--no-browser`.
  - Resolves user email via `users.getProfile`, stores refresh token in keyring or `0600` file, upserts `gmail_accounts` row, never logs auth code or tokens.
* `sentinel gmail status [--json | --output table|plain]`
  - Shows email, scope, masked credential source/expiry, `history_id`, `last_scan_at`, and scanned investigation count.
* `sentinel gmail scan [--query Q] [--label NAME ...] [--spam] [--limit N] [--since DATE] [--incremental | --no-incremental] [--dry-run] [--only-threats] [--force] [--ai] [--exit-code] [--json | --output ...]`
  - Defaults: `--query "newer_than:7d"` (when `--query` and `--since` omitted on non-incremental / initial runs), `--label INBOX`, `--limit 50` (hard cap `500`), `--incremental` active automatically once `history_id` exists.
  - Pre-scan concurrency lock file (`0600`/`flock`) per account prevents overlapping scans.
  - Checks `sizeEstimate` (`format=minimal` or preflight) against `MAX_UPLOAD_SIZE`, fetches raw RFC 822 with bounded worker pool (`max_workers=4`), skips duplicates via `(gmail_account_id, gmail_message_id)` unless `--force`, respects `STORE_RAW_EMAIL`, feeds `parse_email` + `create_investigation_records`, and sanitizes every untrusted Gmail field via `sentinel_cli.ui.safe.{safe_str,safe_markup,safe_text}` and existing `verdict_symbol_and_style`.
* `sentinel gmail disconnect [--purge]`
  - Calls `oauth2.googleapis.com/revoke`, deletes token from keyring/`0600` file, cleans `gmail_accounts` lock/cursor, keeps investigations by default unless `--purge` is passed.

---

## 8. Checkpoint 0 Decisions Needed Before Stage 1

1. **Base branch confirmation:** `feat/gmail-integration` is currently branched from `ui/terminal-redesign` (`96c72db`, containing the refactored `sentinel_cli/`). Confirm whether Stages 1–5 should stay on this base or rebase onto `main`.
2. **Design scope confirmation:** Confirm proceeding with **CLI-first + documented follow-up note for API mode** (reusing `sentinel_cli` + existing deterministic pipeline, keeping DB completely free of OAuth tokens).
3. **`httpx` + optional `keyring` confirmation:** Confirm adopting `httpx` + GET-only allowlist wrapper over `google-api-python-client`, and optional `keyring` with `0600` file fallback.
4. **`--exit-code` approval:** Confirm enabling opt-in `--exit-code` on `sentinel gmail scan` (`0` benign/clean, `1` error, `2` suspicious found, `3` malicious/phishing found, matching `sentinel analyze --exit-code`).
