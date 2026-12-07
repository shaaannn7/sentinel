# Runbook: Database Saturation, Connection Exhaustion, or Readiness Degradation

## Trigger & Alerts
- Alert: Kubernetes `/ready` returning HTTP `503` (`db: "unavailable"` or `migrations: "pending"`) or `SentinelApiHigh5xxRate`.
- Symptom: Latency spike on `GET /api/v1/investigations`, SQLAlchemy timeout errors, or pods removed from Service endpoints.

## Triage Steps

1. **Check deep `/ready` payload locally or inside pod:**
   ```bash
   curl -i http://127.0.0.1:8000/ready
   ```
   Look at `db`, `migrations`, and `queue` fields:
   - `migrations: "pending"` -> Schema revision mismatch vs image (`alembic_version`).
   - `db: "unavailable"` -> PostgreSQL unreachable, pool exhausted, or disk full.
2. **Inspect PostgreSQL connections & active queries:**
   ```sql
   SELECT state, count(*) FROM pg_stat_activity GROUP BY state;
   SELECT pid, now() - query_start AS duration, wait_event_type, left(query, 120)
   FROM pg_stat_activity WHERE state <> 'idle' ORDER BY duration DESC LIMIT 15;
   ```
3. **Check disk and table bloat:** Verify PVC free space (`df -h`) and row volume on `investigations`, `audit_logs`, and `email_artifacts`.

## Mitigation & Recovery

- **Pending migration:** Verify `helm` pre-upgrade job (`sentinel-migrate`) logs and complete `alembic upgrade head` before restarting traffic. Do NOT bypass `/ready` checks.
- **Excess API/Worker connections:** Right-size SQLAlchemy pool settings (`pool_size`, `max_overflow`) relative to PostgreSQL `max_connections` minus reserved admin slots, and pause runaway HPA worker scaling if Postgres CPU > 90%.
- **Storage pressure from old cases:** Run tenant retention enforcement (`python -m app.cli purge-expired`) after confirming backup integrity.
- **Backup before destructive DDL:** Always run `./scripts/backup_restore.sh backup` before manual index rebuilds or schema recovery.
