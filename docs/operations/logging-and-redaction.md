# Structured Logging & Secret Redaction Policy

SENTINEL emits structured JSON logs (`LOG_FORMAT=json`, configurable `LOG_LEVEL`) across both the FastAPI service (`app.main`) and RQ background workers (`app.worker`).

## Correlation Fields

Every JSON log record carries standard structured fields alongside `ContextVar`-propagated correlation identifiers when present:

| Field | Source | Scope |
| --- | --- | --- |
| `timestamp` | UTC / formatter timestamp | All logs |
| `level` | Python logging level (`INFO`, `WARNING`, `ERROR`) | All logs |
| `logger` | Module logger name | All logs |
| `message` | Redacted operational event message | All logs |
| `request_id` | Sanitized `X-Request-ID` header or generated UUID | HTTP requests & propagated RQ worker tasks |
| `tenant_id` | Resolved `AuthUser.tenant_id` or queued job `tenant_id` | Authenticated HTTP requests & worker jobs |
| `job_id` | RQ / analysis job identifier | Worker tasks |
| `investigation_id` | Optional extra field on investigation log calls | Analysis pipeline |

## Explicit Redaction Rules (`app/core/logging.py`)

`SanitizingFilter` and `JSONFormatter` enforce redaction before log lines hit `stdout` or exception traces:

1. **Never log raw secrets or credentials:** API keys (`snt_*`), JWTs (`eyJ...`), HTTP `Authorization` / `Bearer` / `Basic` tokens, `Cookie` / `Set-Cookie` / `X-CSRF-Token` headers, `refresh_token`, `client_secret`, `signing_secret`, `CREDENTIALS_MASTER_KEY`, wrapped DEKs, `totp_secret`, and URL-embedded `user:password@host` credentials are masked with `[REDACTED]`, `[REDACTED_JWT]`, or `[REDACTED_API_KEY]`.
2. **Never log raw email bodies:** Email HTML bodies, plain-text payloads (`plain_body`, `html_body`, `raw_email`), and attachment contents are excluded from application logs and outbound error strings.
3. **Never log raw external LLM prompts/responses:** LLM audit persistence and log output store validation statuses, rule/evidence IDs, and sanitized summaries only.

## Verification

`apps/api/app/tests/test_logging_and_redaction.py` seeds known passwords, `snt_*` API keys, JWTs, connector secrets, webhook signing secrets, and email body canary strings, executes end-to-end API + worker operations with JSON logging active, parses every emitted JSON log entry, and asserts zero leakage of any canary secret in `message`, `exception`, or top-level fields.
