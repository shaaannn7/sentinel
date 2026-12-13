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
