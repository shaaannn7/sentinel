# Gmail CLI Integration — Security Audit & Verification Report

**Branch:** `feat/gmail-integration` (branched from `ui/terminal-redesign` @ `96c72db`)  
**Scope:** Stages 1–5 Gmail OAuth CLI integration (`sentinel gmail connect | status | scan | disconnect`), read-only Gmail REST client, token storage, database schema, CLI output escaping, secret-scanning config, and deprecated IMAP compatibility.  
**Audit Methods & Skills Applied:** `attacking-oauth-oidc`, `exploiting-ssrf`, `semgrep-rule-creator`, `differential-review`, `variant-analysis`, `fp-check`, `reporting-security-findings`, `bug-reaper`, `supply-chain-risk-auditor`.

---

## 1. Executive Summary

- **Read-Only Contract Verified:** All Gmail API operations strictly use `HTTP GET` over four allowlisted routes (`/gmail/v1/users/me/profile`, `/gmail/v1/users/me/messages`, `/gmail/v1/users/me/messages/{id}`, `/gmail/v1/users/me/history`) with `follow_redirects=False` and TLS verification enabled. Broad mail scopes (`gmail.modify`, `gmail.send`, `mail.google.com`, etc.) are rejected before credential storage.
- **Automated Static & Dynamic Gates Passing:**
  - **Custom Semgrep (5 rules):** `5/5` rule unit test suites passing; `0` findings across `10` Gmail integration, model, migration, CLI command, and security test files (`~100.0%` parsed).
  - **Gitleaks Secret Scanning:** `0` leaks found across all `12` Gmail feature commits (`96c72db..HEAD`), working-tree scans (`apps/api/app/integrations/gmail`, `apps/api/sentinel_cli`, `test_gmail_cli_security.py`, `test_gmail_cli_oauth.py`, `docs/integrations`), plus positive synthetic leak verification (`4/4` custom rules firing on fake secrets).
  - **Focused Regression Pytest Suite (16 modules):** `121 passed, 0 failed` in `45.84s` (`71` dedicated `test_gmail_cli_*.py` tests + `50` CLI UI, watch, mail connector, migration, logging/redaction, auth/secrets, and deterministic rule tests).
  - **Zero New Dependencies:** Implemented cleanly atop existing `httpx`, `sqlalchemy`, `alembic`, and `rich` dependencies (`keyring` optional with runtime fallback).
- **Live Release Gate (Blocked for Automated Harness):** Live interactive Google Cloud Console OAuth consent + real `@gmail.com` inbox verification cannot execute in an offline sandbox without browser interaction and user-owned OAuth credentials; covered by the manual owner checklist in [gmail.md](gmail.md#owner-manual-live-gmail-verification-checklist-blocked-for-automated-agents).

---

## 2. Trust Boundary & Control Analysis

### 2.1 OAuth 2.0 Installed-App PKCE (`app/integrations/gmail/oauth.py`)
- **PKCE (`S256`):** Uses `secrets.token_urlsafe(64)` verifier and SHA-256 `S256` challenge (`generate_pkce_pair`).
- **Loopback Callback Listener (`_SingleUseCallbackServer`):** Binds strictly `("127.0.0.1", 0)` with `allow_reuse_address = False`. Rejects non-GET HTTP methods (`405`), unrelated paths (`404`), and missing/mismatched `state` checked via `hmac.compare_digest` (aborts after `>= 5` invalid CSRF probes). Enforces single-use `consumed` flag (`410` on replay) and responds with `Content-Security-Policy: default-src 'none'`, `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, and `X-Frame-Options: DENY`.
- **Scope Enforcement (`_validate_granted_scope`):** Requests `https://www.googleapis.com/auth/gmail.readonly`. Any response explicitly listing a broad/write mail scope (`_WRITE_OR_BROAD_MAIL_SCOPES`) or omitting `gmail.readonly` raises `GmailOAuthError` without saving tokens. Note: an empty `scope` string falls back per RFC 6749 §5.1 (some OAuth servers omit `scope` on token refresh when unchanged from the granted scope).
- **Token Revocation & Exchange:** Posts form-encoded bodies (`application/x-www-form-urlencoded`) to `/token` and `/revoke` — refresh/access tokens are never placed in query parameters.

### 2.2 SSRF & Redirect Prevention (`app/integrations/gmail/config.py`, `client.py`)
- **Strict Endpoint Validation (`_validate_base_url`):**
  - Default/production hosts are restricted to `accounts.google.com`, `oauth2.googleapis.com`, and `gmail.googleapis.com` and must use `https://`, port unset or `443`, and empty/`/` path.
  - Non-Google hosts are permitted **only** on loopback (`127.0.0.1`, `localhost`, `::1`) for local fake test harnesses, with `trust_env=False` and an explicit `WARNING` log.
  - Credentials embedded in URL userinfo (`user:pass@`), query strings, fragments, cloud metadata IPs (`169.254.169.254`, `metadata.google.internal`), arbitrary hosts, and malformed bracketed IPv6 inputs raise `GmailConfigError`.
- **No Redirect Following:** Both `_oauth_http_client` and `GmailReadOnlyClient` configure `follow_redirects=False` (`test_gmail_api_client_never_follows_302_redirects` confirms HTTP `302 -> 169.254.169.254` fails closed).
- **Zero Email-Body Network Fetches:** `test_gmail_scan_contacts_only_fake_loopback_host_no_body_url_fetches` verifies scanning messages containing external tracking pixels and metadata URLs contacts strictly `{"127.0.0.1"}`.

### 2.3 Secret Storage & Logging Hygiene (`token_store.py`, `.gitleaks.toml`)
- **Storage Backend:** Uses OS Keyring (`sentinel-gmail`) when functional, falling back with a one-time notice to `<CONFIG_DIR>/gmail_tokens.json` (`0700` dir, atomic temp write + `0600` chmod) and refusing symlinks or `0077` group/world permissions.
- **Database Isolation (`app/models/gmail.py`):** `gmail_accounts` stores `email`, `granted_scope`, `history_id`, and `last_scan_at` only — zero secret/token columns.
- **Log & Output Redaction:** Tokens are never logged or returned in full (`OAuthTokenResult.__repr__` omits tokens; CLI prints `mask_secret` trailing 4 chars only; `test_gmail_cli_oauth.py` and `test_gmail_cli_security.py` verify canary refresh tokens, access tokens, client secrets, and email-body canaries never leak to stdout, stderr, logs, or exported HTML reports).

### 2.4 Terminal & HTML Output Safety (`gmail_cmd.py`, `sentinel_cli/ui/safe.py`)
- `_format_untrusted_markup` strips ANSI/control/bidi characters and defangs URLs **before** length truncation, and runs `rich.markup.escape` **after** truncation so truncation cannot split escape sequences or let ESC sequences crowd out visible text.
- Tested against hostile CSI/OSC8 hyperlinks, Bidi RLMs, zero-width spoofs, `[red]`/`[on white]` Rich tags, and `<script>` / `onerror=` payloads in `--export` HTML.

---

## 3. Security Findings, Triage (`fp-check`), & Remediations

### 3.1 Resolved in Stage 5

| ID | Severity | Component | Finding & Remediation | Verification |
| --- | --- | --- | --- | --- |
| **GMAIL-01** | Low/Hardening | `app/integrations/gmail/config.py` | Malformed bracketed IPv6 override `http://[::1]:8080@evil.example.net` raised raw `ValueError` inside Python 3.14 `urllib.parse.urlsplit` instead of `GmailConfigError`, and official Google hosts lacked explicit port/path checks (`https://gmail.googleapis.com:8443/custom`). Wrapped `urlsplit` in `try/except ValueError -> GmailConfigError` and enforced `port in (None, 443)` + `path in ("", "/")` for `allowed_prod_hosts`. | `test_ssrf_endpoint_override_bypasses_blocked` (`7/7` cases passing) |
| **GMAIL-02** | Low | `sentinel_cli/commands/gmail_cmd.py` | Error/warning format strings (`exc`, `notice_text`, `revoke_warning`, `db_stats.history_id`, `item.external_id`) used `safe_str` or raw string interpolation instead of `safe_markup` inside Rich markup console/table strings. Updated all remaining console/table interpolation sites to `safe_markup(..., defang=False)`. | Custom Semgrep Rule 5 (`0` findings) & `test_gmail_cli_outputs.py` |
| **GMAIL-03** | Info/CI | `.gitleaks.toml` | Initial `1//[0-9A-Za-z_-]{20,}` rule triggered false positives inside base64 `.eml` training corpus blobs, and synthetic fixtures in `test_gmail_cli_oauth.py` matched history scan. Tightened rule with start/delimiter prefix via `secretGroup = 1` and allowlisted strictly the 5 named synthetic canary/test fixture literals while keeping full detection for real `GOCSPX-`, `ya29.`, `1//`, and Desktop client JSON secrets. | `gitleaks git --log-opts="96c72db..HEAD"` (`0` leaks) + positive `/tmp` smoke test (`4` detections) |

### 3.2 Out-of-Scope Pre-Existing Variants Identified (`variant-analysis`)

| Location | Observation & `fp-check` Triage | Disposition |
| --- | --- | --- |
| `sentinel_cli/commands/report.py:258-266`, `sentinel_cli/commands/explain_cmd.py:126` | **Confirmed Variant:** `sentinel view <id>` and `sentinel analyze` pass untrusted `inv.sender` / `inv.subject` and `report.narrative` through `safe_str(...)` (control/defang strip without `rich.markup.escape`) inside Rich markup console f-strings. `sentinel gmail scan` already avoids this via `_format_untrusted_markup`. | Left untouched to keep Stage 5 scoped strictly to Gmail CLI; recommended as a follow-up CLI UI fix. |
| `sentinel_cli/commands/brain_cmd.py:42`, `sentinel_cli/commands/interactive.py:173` | Flagged by Semgrep Rule 5 cross-command sweep for unescaped `{exc}` in `err_console.print(...)`. Triaged as **low risk / local-only**: `brain_cmd` prints local JSON file parse error for `meta_path`, and `interactive` prints `shlex.split` error for user's own REPL input. | Recorded as informational only; out of Gmail scope. |

---

## 4. Custom Semgrep Rules & CI Placement Note

Per the implementation plan, these 5 custom Semgrep rules were authored and validated under `/tmp/gmail-semgrep-rules/` (paired `# ruleid:` and `# ok:` tests passing `5/5`, and `0` findings across all 10 Gmail modules/migration/test files). **They have NOT been committed under `.semgrep/` yet pending owner approval.**

```yaml
# 1. gmail-non-get-http.yaml
rules:
  - id: sentinel-gmail-non-get-http
    languages: [python]
    severity: ERROR
    message: >
      Write or mutating HTTP methods (POST/PUT/PATCH/DELETE) are forbidden in
      read-only Gmail integration modules outside explicit OAuth token/revoke
      endpoints.
    metadata:
      category: security
      cwe: "CWE-284: Improper Access Control"
    patterns:
      - pattern-either:
          - pattern: $CLIENT.put(...)
          - pattern: $CLIENT.patch(...)
          - pattern: $CLIENT.delete(...)
          - pattern: $CLIENT.request("POST", ...)
          - pattern: $CLIENT.request("PUT", ...)
          - pattern: $CLIENT.request("PATCH", ...)
          - pattern: $CLIENT.request("DELETE", ...)
          - pattern: httpx.post(...)
          - pattern: httpx.put(...)
          - pattern: httpx.patch(...)
          - pattern: httpx.delete(...)
          - patterns:
              - pattern: $CLIENT.post(...)
              - pattern-not: 'client.post(token_url, data=form)'
              - pattern-not: 'client.post(revoke_url, data={"token": token})'
      - pattern-not: db.delete(...)
      - pattern-not: store.delete(...)
```

```yaml
# 2. gmail-secret-logging.yaml
rules:
  - id: sentinel-gmail-secret-logging
    languages: [python]
    severity: ERROR
    message: >
      Potential logging or terminal printing of OAuth token/secret material.
      Pass through mask_secret() or omit secret fields completely.
    metadata:
      category: security
      cwe: "CWE-532: Insertion of Sensitive Information into Log File"
    patterns:
      - pattern-either:
          - pattern: $LOG.$METH(..., refresh_token, ...)
          - pattern: $LOG.$METH(..., access_token, ...)
          - pattern: $LOG.$METH(..., client_secret, ...)
          - pattern: $LOG.$METH(..., code_verifier, ...)
          - pattern: $LOG.$METH(..., creds.refresh_token, ...)
          - pattern: $LOG.$METH(..., creds.access_token, ...)
          - pattern: '$LOG.$METH(..., f"...{refresh_token}...")'
          - pattern: '$LOG.$METH(..., f"...{access_token}...")'
          - pattern: '$LOG.$METH(..., f"...{client_secret}...")'
          - pattern: '$LOG.$METH(..., f"...{code_verifier}...")'
          - pattern: '$LOG.$METH(..., f"...{creds.refresh_token}...")'
          - pattern: '$LOG.$METH(..., f"...{creds.access_token}...")'
          - pattern: print(..., refresh_token, ...)
          - pattern: print(..., access_token, ...)
          - pattern: 'print(..., f"...{refresh_token}...")'
          - pattern: 'print(..., f"...{access_token}...")'
      - metavariable-regex:
          metavariable: $LOG
          regex: ^(logger|logging|console|err_console|sys\.stdout|sys\.stderr)$
      - pattern-not: $LOG.$METH(..., mask_secret(...), ...)
      - pattern-not: httpx.$ANY(...)
```

```yaml
# 3. gmail-tls-verify-disabled.yaml
rules:
  - id: sentinel-gmail-tls-verify-disabled
    languages: [python]
    severity: ERROR
    message: >
      Disabling TLS certificate verification or enabling automatic redirect
      following in Gmail HTTP clients creates MITM and SSRF bypass risks.
    metadata:
      category: security
      cwe: "CWE-295: Improper Certificate Validation"
    pattern-either:
      - pattern: httpx.Client(..., verify=False, ...)
      - pattern: httpx.AsyncClient(..., verify=False, ...)
      - pattern: httpx.get(..., verify=False, ...)
      - pattern: httpx.post(..., verify=False, ...)
      - pattern: httpx.Client(..., follow_redirects=True, ...)
      - pattern: httpx.AsyncClient(..., follow_redirects=True, ...)
      - pattern: ssl._create_unverified_context(...)
```

```yaml
# 4. gmail-broad-oauth-scope.yaml
rules:
  - id: sentinel-gmail-broad-oauth-scope
    languages: [python]
    severity: ERROR
    message: >
      Google OAuth mail scopes broader than gmail.readonly violate the
      read-only Gmail CLI design contract.
    metadata:
      category: security
      cwe: "CWE-250: Execution with Unnecessary Privileges"
    patterns:
      - pattern-either:
          - pattern: '"$SCOPE"'
      - metavariable-regex:
          metavariable: $SCOPE
          regex: ^https://(mail\.google\.com/?|www\.googleapis\.com/auth/gmail\.(modify|compose|send|insert|labels|settings\..*))$
      - pattern-not-inside: |
          _WRITE_OR_BROAD_MAIL_SCOPES = ...
```

```yaml
# 5. gmail-unescaped-rich-markup.yaml
rules:
  - id: sentinel-gmail-unescaped-rich-markup
    languages: [python]
    severity: WARNING
    message: >
      Untrusted Gmail field or exception passed into Rich console/table output
      without safe_markup() or _format_untrusted_markup() escaping.
    metadata:
      category: security
      cwe: "CWE-150: Improper Neutralization of Escape, Meta, or Control Sequences"
    patterns:
      - pattern-either:
          - patterns:
              - pattern-either:
                  - pattern: $OUT.print(..., $UNTRUSTED, ...)
                  - pattern: '$OUT.print(..., f"...{$UNTRUSTED}...", ...)'
              - metavariable-regex:
                  metavariable: $OUT
                  regex: ^(console|err_console)$
          - pattern: $TBL.add_row(..., $UNTRUSTED, ...)
          - pattern: '$TBL.add_row(..., f"...{$UNTRUSTED}...", ...)'
      - metavariable-regex:
          metavariable: $UNTRUSTED
          regex: ^(item\.(subject|sender|snippet|external_id|error|message_id)|summary\.(email|granted_scope)|creds\.email|revoke_warning|live_error|exc|history_id|db_stats\.history_id)$
      - pattern-not-inside: safe_markup(...)
      - pattern-not-inside: _format_untrusted_markup(...)
```

---

## 5. Verification Ledger & Environment Caveats

| Check | Scope | Result |
| --- | --- | --- |
| `pytest` Gmail CLI + regression suite | 16 modules (`test_gmail_cli_{oauth,scan,resilience,outputs,security}.py`, `test_sentinel_cli_ui.py`, `test_watch_cli.py`, 5 connector suites, `test_multitenancy_migrations.py`, `test_logging_and_redaction.py`, `test_auth_and_secrets.py`, `test_deterministic_rules_p7.py`) | **121 passed, 0 failed** (`71` Gmail CLI tests + `50` regression tests, `45.84s`) |
| `pytest` broader backend sweep | 35 runnable test modules (`--ignore=test_eval_harness.py`, `test_hostile_inputs.py`, `test_security_hardening.py` omitted on import because optional `skops` / `hypothesis` are not installed in host Python) | **189 passed, 7 failed** — all 7 failures (`test_ml_integrity.py` x4, `test_core_pipeline_fixes.py::test_brain_explain_...`, `test_tenant_isolation.py::test_cross_tenant_investigation_and_brain_isolation`, `test_analyst_feedback_and_dispatch.py::...`) fail solely due to missing optional `skops` / `BrainClassifier` |
| `semgrep --test` & `semgrep` scan | 5 custom rules tested + scanned against 10 Gmail code/model/migration/test files | **5/5 rule suites pass; 0 findings across 10 files** |
| `gitleaks git` & `gitleaks detect` | `96c72db..HEAD` (`12` commits) + `app/integrations/gmail`, `sentinel_cli`, `test_gmail_cli_security.py`, `test_gmail_cli_oauth.py`, `docs/integrations` + `/tmp` leak smoke test | **0 leaks** across repo commits & directories; **4/4 synthetic leak patterns detected** |
| Live Google OAuth / Gmail API | Interactive Google Cloud Desktop OAuth flow & live `@gmail.com` inbox | **BLOCKED** in offline sandbox without browser or user credentials (owner manual checklist in [gmail.md](gmail.md#owner-manual-live-gmail-verification-checklist-blocked-for-automated-agents)) |
