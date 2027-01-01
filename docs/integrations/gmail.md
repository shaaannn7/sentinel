# Gmail CLI Integration (Read-Only OAuth 2.0 + PKCE)

SENTINEL integrates directly with personal `@gmail.com` and Google Workspace mailboxes from the CLI (`sentinel gmail`) using **OAuth 2.0 Installed App + PKCE (`S256`)** and strictly **read-only** Gmail REST API access (`https://www.googleapis.com/auth/gmail.readonly`).

> [!IMPORTANT]
> The legacy IMAP preset `sentinel inbox --provider gmail` (which used App Passwords) is **deprecated** in favor of `sentinel gmail`. It remains functional for backwards compatibility and prints a deprecation notice directing users to `sentinel gmail connect`.

---

## Security & Privacy Guarantees

### What Data Is Read

- **Scope:** Requests strictly `https://www.googleapis.com/auth/gmail.readonly`. Any token exchange or refresh response missing `gmail.readonly` or returning broader scopes (`gmail.modify`, `gmail.send`, `gmail.compose`, `mail.google.com`, etc.) is rejected and never saved.
- **Read-Only Transport Enforcement:** `GmailReadOnlyClient` permits **only `HTTP GET`** against four allowlisted paths:
  - `/gmail/v1/users/me/profile`
  - `/gmail/v1/users/me/messages`
  - `/gmail/v1/users/me/messages/{id}`
  - `/gmail/v1/users/me/history`
- **Hardened HTTP Client:** TLS certificate verification is always active, HTTP redirects are never followed (`follow_redirects=False`), proxy environment variables are bypassed for loopback test hosts (`trust_env=False` on `127.0.0.1` / `localhost` / `::1`), and override URLs are restricted strictly to official Google origins or loopback test servers.
- **No Unsolicited Fetches:** Email bodies, links, and remote images inside messages are never fetched over the network during scanning.
- **Restricted Scope Disclosure:** `gmail.readonly` is a Google Restricted Scope. Self-hosted single-user Desktop OAuth credentials operate under Google Cloud **Testing** mode (listed test users) or Google Workspace **Internal** mode without public Google verification. Distributing shared multi-user SaaS OAuth credentials publicly requires Google OAuth App Verification and CASA assessment.

### What Is Stored and Where

| Artifact | Storage Location | Controls |
| --- | --- | --- |
| OAuth access & refresh tokens | OS Keyring (`keyring`, service `sentinel-gmail`) or fallback `~/.config/sentinel/gmail_tokens.json` | Fallback uses `0700` dir, `0600` atomic file write, symlink refusal, and one-time warning; never saved to DB or printed in logs/CLI (only trailing 4 chars via `mask_secret`) |
| Google Desktop OAuth client credentials | Env (`GMAIL_CLIENT_ID`, optional `GMAIL_CLIENT_SECRET`) or `~/.config/sentinel/gmail_client.json` | File loader enforces `0600` POSIX permissions and refuses symlinks (`SENTINEL_GMAIL_CLIENT_CONFIG` override supported) |
| Mailbox sync metadata | Local DB table `gmail_accounts` | Stores `email`, `granted_scope`, `history_id`, and `last_scan_at` **only** (zero token columns) |
| Scan investigations | Local DB table `investigations` | Stores `source_type="gmail"`, `external_id="gmail_<sha256_prefix>"`, `source_message_id`, `thread_id`, verdict, score, and indicators; identical deduplication & privacy controls as `sentinel analyze` |
| Raw `.eml` bodies | Disabled by default (`store_raw_email=false`) | Raw bodies are decoded and analyzed in memory; persisted only when `STORE_RAW_EMAIL` / org retention requires it |

### Local Processing vs. External AI/TI Disclosure

By default (`sentinel gmail scan`), detection, header/authentication parsing, heuristic scoring, and TF-IDF/ML analysis execute locally on your machine. When `--ai` is passed with `AI_PROVIDER=mock`, no message content leaves the host. If you configure an external LLM provider or live Threat Intelligence APIs, `sentinel gmail scan` prints a warning banner noting that extracted indicators/evidence were transmitted externally and records `third_party_ai_sent` / `third_party_ti_provider` in JSON output.

---

## Google Cloud Console Setup (Step-by-Step)

Because Desktop OAuth credentials belong to the operator rather than being hardcoded in SENTINEL, create your own OAuth client once in Google Cloud Console:

1. **Create or select a project** in [Google Cloud Console](https://console.cloud.google.com/) (for example, `sentinel-gmail-cli`).
2. **Enable the Gmail API:** go to **APIs & Services -> Library**, search for **Gmail API**, and click **Enable**.
3. **Configure the OAuth consent screen** (**Google Auth Platform -> Branding / Audience / Data Access**):
   - **Personal `@gmail.com` accounts:** select **External** and leave Publishing Status in **Testing**. Under **Audience -> Test users**, add the exact Gmail address you plan to scan. Refresh tokens issued in Testing mode expire after **7 days**.
   - **Google Workspace organizations:** select **Internal** so Workspace users authenticate without Testing-mode 7-day expiry or external verification.
   - Under **Data Access -> Scopes**, add only `https://www.googleapis.com/auth/gmail.readonly`.
4. **Create Desktop OAuth credentials:** go to **APIs & Services -> Credentials -> + Create Credentials -> OAuth client ID**, choose **Desktop app**, give it a name (e.g., `SENTINEL CLI`), and click **Create**.
5. **Configure credentials for SENTINEL** using either method:
   - **Environment variables** (for example in your shell or `.env`):
     ```bash
     export GMAIL_CLIENT_ID="1234567890-abcdefg.apps.googleusercontent.com"
     # Optional if Google issued a desktop client secret:
     export GMAIL_CLIENT_SECRET="GOCSPX-..."
     ```
   - **Or `0600` Desktop JSON file** downloaded from Google Cloud Console:
     ```bash
     mkdir -p ~/.config/sentinel
     chmod 700 ~/.config/sentinel
     mv ~/Downloads/client_secret_*.json ~/.config/sentinel/gmail_client.json
     chmod 600 ~/.config/sentinel/gmail_client.json
     ```
6. **Connect from the terminal:** run `sentinel gmail connect`.
   - On **External (Testing)** apps, Google shows an **"Google hasn't verified this app"** notice. Verify the app name matches your own Google Cloud project, click **Continue**, and confirm only **"Read all your email"** permission (`gmail.readonly`) is requested.
   - SENTINEL binds a single-use HTTP listener on `127.0.0.1:<ephemeral_port>` with random `state` validation and PKCE `S256` challenge, exchanges the code for tokens, fetches `/gmail/v1/users/me/profile`, and closes the listener immediately.

---

## Command Reference

### `sentinel gmail connect`

Authorize a mailbox interactively or print the authorization URL for manual opening:

```bash
sentinel gmail connect
sentinel gmail connect --no-browser --timeout 180
sentinel gmail connect --json
```

Options:
- `--no-browser` — print the OAuth authorization URL to stderr instead of launching a browser
- `--timeout TIMEOUT` — OAuth loopback callback timeout in seconds (default `120`)
- `--json` / `--output {table,json,plain}` — machine-readable or plain output

### `sentinel gmail status`

Inspect locally stored connection metadata, backend (`keyring` vs `0600` file), masked token suffix, `historyId` cursor, last scan timestamp, and investigated message count:

```bash
sentinel gmail status
sentinel gmail status --check
sentinel gmail status --json
```

Options:
- `--check` — perform a live token refresh check and `users.getProfile` verification (exits `1` if expired/revoked)
- `--json` / `--output {table,json,plain}` — structured output

### `sentinel gmail scan`

Fetch and analyze Gmail messages read-only using the full SENTINEL phishing analysis pipeline:

```bash
sentinel gmail scan
sentinel gmail scan --dry-run
sentinel gmail scan --query "newer_than:3d" --spam --only-threats
sentinel gmail scan --exit-code --only-threats
```

Options:
- `--query QUERY` — Gmail search query (default `newer_than:7d`)
- `--label LABEL` — Gmail label ID to filter (repeatable; default `INBOX`, ignored if `--spam` explicitly targets all mail/spam)
- `--spam` — include `SPAM` folder messages (mapped cleanly via `includeSpamTrash=true`)
- `-n, --limit LIMIT` — maximum messages to scan (`1..500`, default `25`)
- `--since SINCE` — scan messages on/after `YYYY-MM-DD` or ISO timestamp
- `--incremental` / `--no-incremental` — use stored `historyId` cursor via `users.history.list` when unfiltered; falls back automatically on `HTTP 404` expired history cursor
- `--dry-run` — preview candidate message IDs, sizes, labels, and safe snippets without downloading raw bodies or modifying cursor state
- `--only-threats` — display only `suspicious` or `malicious` findings in terminal output
- `--force` — re-analyze messages already recorded in the local database
- `--ai` — run SENTINEL AI multi-agent enrichment stage
- `--exit-code` — return verdict-based exit code (`0` benign, `1` error, `2` suspicious, `3` malicious)
- `--json` / `--output {table,json,plain}` — JSON (`counts`, `items`, `sync_mode`, `history_id_*`, disclosure flags) or TSV output

### `sentinel gmail disconnect`

Revoke the OAuth token remotely at Google's revoke endpoint (`POST /revoke` form body) and delete stored credentials locally:

```bash
sentinel gmail disconnect
sentinel gmail disconnect --purge
sentinel gmail disconnect --json
```

Options:
- `--purge` — also delete the local `gmail_accounts` cursor record and linked Gmail `investigations`

---

## Practical Query Recipes

```bash
# 1. Incremental daily inbox triage showing threats only
sentinel gmail scan --only-threats

# 2. Preview candidates before fetching raw RFC 822 payloads
sentinel gmail scan --dry-run -n 50

# 3. Inspect Spam folder from the last 3 days and fail automation on threats
sentinel gmail scan --spam --query "newer_than:3d" --only-threats --exit-code

# 4. Hunt dangerous inbound archives/HTML attachments (full query mode, excluding self)
sentinel gmail scan --no-incremental --query "has:attachment filename:(zip OR iso OR html OR lnk) from:(-me)"

# 5. Deep forensic inspection + safe static HTML report export for a flagged item
sentinel view <external_id>
sentinel view <external_id> --export ./finding.html
```

---

## Troubleshooting

| Symptom | Cause & Resolution |
| --- | --- |
| `invalid_grant` / `Gmail refresh token is expired or revoked` | Refresh token exceeded the **7-day Testing expiration** or user revoked app access in Google Account settings. Run `sentinel gmail connect` to re-authorize. For Workspace domains, switch OAuth Consent Screen user type to **Internal**. |
| `GMAIL_CLIENT_ID` missing or `gmail_client.json` error | Export `GMAIL_CLIENT_ID` (and optional `GMAIL_CLIENT_SECRET`) or save Desktop OAuth JSON at `~/.config/sentinel/gmail_client.json` with `chmod 600` (symlinks and group/world-readable files are refused). |
| `429` / `403 rateLimitExceeded` | Gmail quota limit hit; client backs off using `Retry-After` (seconds or HTTP-date) plus exponential jitter. If exhausted, retry with a smaller `-n` limit. |
| `HTTP 404` on `historyId` (`history_expired_fallback`) | Google purged the old `historyId` window. SENTINEL logs a warning, falls back automatically to a query-based scan, and deduplicates existing messages by `(source_type, external_id)`. |
| Headless / remote SSH terminal fails to open browser | Run `sentinel gmail connect --no-browser --timeout 180` and either forward the printed `127.0.0.1:<port>` callback port via SSH (`ssh -L <port>:127.0.0.1:<port> ...`) or run on the local workstation. |
| Lock / concurrent scan refusal | An active `flock` lock prevents two simultaneous `sentinel gmail scan` processes from racing on `historyId`. Wait for the active scan to finish. |
| OS Keyring warning on headless Linux | If DBus / SecretService is unavailable, SENTINEL saves tokens into a `0600` JSON file under `0700` `~/.config/sentinel/`. Keep filesystem permissions private or enable a system keyring daemon. |

---

## Authorized Mailbox Policy

Only connect and scan Gmail accounts that you own or have explicit written authorization to inspect. Handle exported HTML/JSON reports and stored investigation metadata in accordance with your organization's data classification and retention policies (`sentinel gmail disconnect --purge` removes all local Gmail DB history on demand).

---

## Enterprise & API Mode (Follow-Up Design Note)

SENTINEL intentionally separates **local CLI OAuth (`sentinel gmail`)** from **server/API organization connectors**:

- **Current Multi-Tenant Server Support:** Google Workspace Domain-Wide Delegation and server-managed Gmail connectors are implemented in [Google Workspace Connector Guide](../connectors/google-workspace.md) via `POST /api/v1/connectors` (`connector_type="gmail"`), encrypting service-account keys or refresh tokens under tenant `CREDENTIALS_MASTER_KEY`.
- **Why Server Interactive User OAuth Is Deferred:** Adding interactive per-user "Connect Gmail" OAuth in the web UI / API server introduces distinct requirements beyond a local Desktop CLI:
  1. CSRF-bound server OAuth `state` signed per `(tenant_id, user_id)` with HTTPS redirect callbacks.
  2. Tenant KMS envelope encryption (`CREDENTIALS_MASTER_KEY`) for multi-user tokens in PostgreSQL + RBAC revocation controls.
  3. Public Google OAuth App Verification + **CASA Tier 2/3 security assessment** if exposed outside a single Workspace tenant or Testing allowlist.
- **Follow-Up Path:** Reuse `GmailReadOnlyClient`, `scan_gmail_messages`, and the `gmail_accounts` schema pattern behind tenant-scoped connector workers when interactive SaaS onboarding is prioritized.

---

## Owner Manual Live Gmail Verification Checklist

> [!WARNING]
> **BLOCKED for automated/sandbox execution:** Real Google Cloud OAuth and live `@gmail.com` inbox testing require interactive browser consent, user-owned Google Cloud Desktop OAuth credentials, and outbound network access. All automated checks in CI run against the loopback `FakeGmailServer` harness (`app/tests/fakes/gmail_fake.py`).

Run these manual steps before external release:

- [ ] Create Desktop OAuth client in Google Cloud Console with **only** `https://www.googleapis.com/auth/gmail.readonly` and configure `GMAIL_CLIENT_ID` (or `0600` `~/.config/sentinel/gmail_client.json`).
- [ ] Run `sentinel gmail connect` and verify only read-only email access is shown on Google's consent screen; confirm browser lands on `127.0.0.1` confirmation page and listener closes immediately.
- [ ] Run `sentinel gmail status --check` and confirm valid profile access, `0700`/`0600` (or OS Keyring) storage, and masked token suffix (never raw access/refresh token).
- [ ] Send a harmless synthetic phishing test message (e.g., mismatched brand display name + test URL) to your test account, run `sentinel gmail scan --dry-run`, then `sentinel gmail scan`.
- [ ] Run `sentinel gmail scan` a second time immediately and verify `incremental_history` sync with `0` duplicate body downloads (`skipped_duplicate` when overlapping).
- [ ] Run `sentinel gmail scan --spam -n 10 --only-threats --exit-code` and verify expected verdict ranking, Rich markup escaping, and exit code (`3` malicious / `2` suspicious / `0` benign).
- [ ] Run `sentinel gmail disconnect` (then test `--purge` if desired), verify Google Account **Third-party apps & services** reflects revocation, and confirm `sentinel gmail status` shows disconnected.
