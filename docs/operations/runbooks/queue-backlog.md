# Runbook: RQ Queue Backlog & Worker Failures

## Trigger & Alerts
- Alert: `SentinelQueueBacklogHigh` (`sentinel_queue_depth{state="queued"} > 250`) or `SentinelDeadLetterJobsGrowing` (`sentinel_queue_depth{state="failed"} > 10`).
- Symptom: Uploaded `.eml`/`.msg` files remain in `QUEUED` status longer than SLA; UI jobs badge stops advancing.

## Triage Steps

1. **Check API readiness and queue depth:**
   ```bash
   curl -fsS http://127.0.0.1:8000/ready | jq .
   curl -fsS http://127.0.0.1:8000/metrics | grep sentinel_queue_depth
   ```
2. **Inspect tenant queue stats & dead-lettered jobs via API:**
   ```bash
   curl -fsS -H "X-API-Key: $ADMIN_API_KEY" http://127.0.0.1:8000/api/v1/jobs/stats | jq .
   curl -fsS -H "X-API-Key: $ADMIN_API_KEY" http://127.0.0.1:8000/api/v1/jobs/dlq | jq .
   ```
3. **Inspect worker structured logs filtered by `job_id` or `tenant_id`:**
   Look for `analysis_stage_failed`, `TenantConcurrencyLimitError`, or `enrichment_partial_degradation` entries.

## Mitigation & Recovery

- **Horizontal scale worker replicas (Kubernetes):**
  - Verify HPA status: `kubectl get hpa sentinel-worker -n sentinel`
  - Temporarily raise `maxReplicas` or scale manually if CPU quota blocks HPA: `kubectl scale deployment/sentinel-worker --replicas=6 -n sentinel`
- **External provider stall slowing workers:**
  - Confirm `sentinel_provider_requests_total` & `GET /api/v1/jobs/stats` `circuit_breakers`. Workers degrade cleanly to `PARTIAL` when enrichment providers fail, so check whether DNS/egress timeouts are approaching `PROVIDER_TIMEOUT_SECONDS`.
- **Safely requeue DLQ investigations after root cause is resolved:**
  ```bash
  curl -fsS -X POST -H "X-API-Key: $ADMIN_API_KEY" \
    "http://127.0.0.1:8000/api/v1/investigations/<investigation_id>/requeue"
  ```
- **Invariant reminder:** Never auto-quarantine or delete mailbox messages during queue recovery.
