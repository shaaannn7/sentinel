# Verified backend API contract

The API is a role-key protected, single-tenant FastAPI service. It accepts
authorized `.eml` uploads and returns deterministic, evidence-backed
investigations. Native verdicts are `benign`, `suspicious`, `phishing`, and
`malicious`; the backend does not provide five independent product classes.
The UI may display `benign` as Safe, but must not relabel `suspicious` as Spam
without an explicit product decision.

## Authentication and common errors

Protected routes accept `X-API-Key: <key>` or `Authorization: Bearer <key>`.
Configured roles are `viewer` (read), `analyst` (create/analyze/enrich), and
`admin` (model retraining). In demo mode with no configured keys, protected
routes use the documented unauthenticated demo principal. Production
deployments must set `DEMO_MODE=false` and configure role keys.

Authentication failures return `401` with a `detail` string; insufficient
roles return `403`. Validation failures return `422` with FastAPI's standard
`detail` list. Application failures use `4xx/5xx` with a safe `detail` and an
`X-Request-ID` header where request processing reached the route. Unexpected
exceptions return:

```json
{
  "error": "An internal server error occurred while processing the request",
  "code": "INTERNAL_SERVER_ERROR",
  "request_id": "..."
}
```

## Endpoints

| Method | Path | Auth | Demo mode |
| --- | --- | --- | --- |
| GET | `/health` | none | yes |
| GET | `/ready` | none | yes; checks DB and best-effort Redis |
| POST | `/api/v1/investigations` | analyst | yes |
| GET | `/api/v1/investigations` | viewer | yes |
| GET | `/api/v1/investigations/{id}` | viewer | yes |
| POST | `/api/v1/investigations/{id}/analyze` | analyst | yes |
| POST | `/api/v1/investigations/{id}/ai-analysis` | analyst | only if provider configured |
| GET | `/api/v1/investigations/{id}/ai-reports` | viewer | yes; may report unavailable |
| POST | `/api/v1/investigations/{id}/enrich` | analyst | yes; mock provider by default |
| GET | `/api/v1/investigations/{id}/report?format=json\|html` | viewer | yes |
| GET | `/api/v1/brain/status` | viewer | yes |
| GET | `/api/v1/brain/explain/{id}` | viewer | yes, if artifact remains available |
| POST | `/api/v1/brain/retrain` | admin | explicit background action |

### `POST /api/v1/investigations`

Multipart form field: `file`, with a filename ending in `.eml`. The body is
bounded by `MAX_UPLOAD_SIZE` (default 10 MiB), empty files are rejected, and
the message is parsed before it is persisted. Successful responses are `200`
and match `InvestigationDetailResponse`. Invalid extension/empty content
returns `400`; an oversized body returns `413`; parse/storage failures return
`400` or `500` respectively.

### Investigation response

`InvestigationResponse` contains `id`, `external_id`, `status`, `subject`,
`sender`, `verdict`, `risk_score`, `confidence`, `confidence_level`, `summary`,
`score_breakdown`, `score_version`, `analysis_warnings`, `created_at`, and
`updated_at`. Detail responses additionally contain `artifacts`, `indicators`,
`auth_results`, `hops`, `evidence`, `findings`, `timeline`, `analysis_stages`,
and `ai_audits`.

### `GET /api/v1/investigations`

Query parameters: `skip >= 0`, `1 <= limit <= 100`, optional exact lowercase
`verdict` and `status`. Response is `{ "total": number, "items": [...] }`.

### Rerun, AI, enrichment, reports

`POST /{id}/analyze` reruns deterministic analysis synchronously and replaces
prior deterministic findings/evidence/timeline/stages. `POST /{id}/ai-analysis`
adds schema-validated, evidence-referenced AI audit records; deterministic
results remain authoritative. `GET /{id}/ai-reports` returns validated public
outputs and excludes stored raw provider output. `POST /{id}/enrich` uses the
configured provider boundary; the current default is deterministic mock
enrichment and private/internal targets are safety-gated. Reports support JSON
or sanitized, sandboxed HTML.

## Operational limitations

The current backend has no mailbox synchronization or Gmail OAuth, no
per-user identity/ownership model, and no multi-tenant data isolation. Any
authenticated viewer can read investigations in the configured database.
Implement a real identity and tenant/ownership model before exposing this
service to multiple organizations. The API is synchronous for analysis and
there is no live inbox status stream.

## Development checks

```bash
cd apps/api
python -m pytest -q
python -m pytest app/tests/test_security_hardening.py app/tests/test_phase1.py -q
```

Use `.env.example` as a placeholder-only template. Never commit provider keys,
API keys, database passwords, or real email artifacts.
