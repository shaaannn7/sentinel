# Runbook: External Provider Outage (Threat Intel / LLM / Geolocation)

## Trigger & Alerts
- Alert: `SentinelProviderCircuitOpenOrFailing` (`sentinel_provider_requests_total{outcome=~"circuit_open|failed"} > 0.1`).
- Symptom: Elevated warnings on `enrichment_partial_degradation` or HTTP 503 on optional `POST /api/v1/investigations/{id}/ai-analysis`.

## Architecture Guarantee

SENTINEL deterministic parsing and scoring run completely offline (`offline_parsing_sandbox`) with no external network dependencies. An upstream Threat-Intel or LLM outage NEVER compromises deterministic verdicts (`SAFE`/`SUSPICIOUS`/`PHISHING`/`MALICIOUS`), though enrichment-backed investigations transition cleanly to `PARTIAL` with explicit warnings.

## Triage Steps

1. **Check active circuit breaker state and provider metrics:**
   ```bash
   curl -fsS -H "X-API-Key: $ADMIN_API_KEY" http://127.0.0.1:8000/api/v1/jobs/stats | jq .circuit_breakers
   curl -fsS http://127.0.0.1:8000/metrics | grep -E "sentinel_provider_(requests|errors)_total"
   ```
2. **Verify tenant AI egress policy vs provider outage:**
   If `/ai-analysis` returns HTTP `403`, confirm `Organization.allow_third_party_ai` in `GET /api/v1/tenant/settings` — `blocked_by_policy` is expected unless explicitly opted in.

## Mitigation & Recovery

- Wait `PROVIDER_CB_RESET_SECONDS` (default 30s) for Redis-backed circuit breaker transition to `HALF_OPEN` once upstream stabilizes.
- If a specific third-party LLM endpoint suffers a prolonged outage, switch `LLM_PROVIDER=mock` / `LLM_MOCK_ENABLED=false` (disabling AI calls cleanly while preserving core triage) or repoint `LLM_API_URL` to an approved regional endpoint.
- Requeue any `PARTIAL` investigations that require external enrichment once providers recover.
