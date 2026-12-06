# Phase 4 Architecture: Asynchronous Pipeline & Scalability

## 1. End-to-End Request & Worker Flow

```text
Client ──POST /api/v1/investigations──▶ API Process
                                          │ 1. Auth + RBAC + Active Org check
                                          │ 2. Validate .eml size, non-empty, MIME sanity
                                          │ 3. Per-tenant queue-depth backpressure check (Redis)
                                          │ 4. Persist staged raw bytes + Investigation(status="queued")
                                          │ 5. Enqueue RQ job with request_id + Retry(backoff)
                                          ▼
                                     202 Accepted (queued)
                                          │
Redis Queue (per-tenant fairness / limits)▼
                                    Worker Process (app.worker)
                                          │ Forks isolated child job process:
                                          │  - setrlimit(RLIMIT_CPU, RLIMIT_AS)
                                          │  - stage transitions: parsing -> analyzing -> enriching
                                          │  - cleanup ephemeral raw file if store_raw_email=false
                                          │  - on enrichment fault: status="partial" (deterministic preserved)
                                          │  - on fatal error/timeout: retry backoff -> DLQ (status="failed")
```

## 2. State Machine & Schema (`investigations`)

**States:** `queued` -> `parsing` -> `analyzing` -> `enriching` -> `completed` | `partial` | `failed`.

- `queued`: Upload accepted and persisted; job scheduled in Redis (`queued_at` set).
- `parsing`: Isolated worker running bounded `email_parser` (`started_at` set); no outbound network calls performed.
- `analyzing`: Deterministic 7-analyzer suite, scoring engine, timeline builder, and advisory `skops` Brain classifier running.
- `enriching`: Optional external/provider enrichment (`ThreatIntelProvider` / configured LLM) protected by circuit breakers, jittered retries, and TTL cache.
- `completed`: Deterministic analysis and any requested enrichment succeeded cleanly (`completed_at` set).
- `partial`: Deterministic parsing/analyzing succeeded and persisted (`verdict` and `risk_score` preserved cleanly), while optional enrichment hit an open circuit, timeout, or upstream error (`error_class` / warning recorded cleanly).
- `failed`: Unrecoverable parsing error, exhausted retries, or hard job timeout (`error_class`, sanitized `error_message`, `request_id`, `dlq_at` set; deterministic partial artifacts never fabricated).

**New Columns (`20261206_0003_async_pipeline_state`):** `job_id`, `attempt_count`, `max_attempts`, `error_class`, `error_message` (safe sanitized summary, max 256 chars), `request_id`, `queued_at`, `started_at`, `completed_at`, `dlq_at`.

## 3. Reliability, Idempotency & Process Isolation

- **Idempotency:** Each worker invocation checks whether `(investigation_id, job_id)` already reached a terminal state (`completed` / `partial`) without an explicit `force_rerun=True` (requeue clears terminal lock cleanly), avoiding duplicate child rows if Redis re-delivers a job after worker restart.
- **Retries & Dead-Letter Queue (DLQ):** RQ `Retry(max=settings.WORKER_MAX_RETRIES, interval=[2, 10, 30])` handles transient failures. Exhausted or timed-out jobs transition to RQ's `FailedJobRegistry` (DLQ) and stamp `Investigation.status = "failed"` and `dlq_at = now`.
- **Requeue & DLQ Endpoints:**
  - `POST /api/v1/investigations/{id}/requeue` (`investigations:analyze`): Safely requeues a `failed` or `partial` investigation (refuses double-enqueue when already `queued`/`parsing`/`analyzing`/`enriching`).
  - `GET /api/v1/jobs/dlq` (`admin` / `owner` — `tenant:settings`): Lists tenant-scoped failed/DLQ investigations cleanly.
- **Process & Resource Isolation (`worker_tasks.py`):**
  - RQ spawns an isolated child process per job (`Worker`, or `SimpleWorker` fallback ONLY when explicitly selected in unit tests); Linux `resource.setrlimit(RLIMIT_CPU, ...)` and `RLIMIT_AS` bound CPU time and virtual memory inside the job child process (restoring cleanly / skipping unsupported OS limits safely on non-Linux hosts).
  - Hard RQ `job_timeout` (`settings.WORKER_JOB_TIMEOUT_SECONDS`, default `60s`) triggers `SIGKILL` fallback (`SIGALRM` -> `SIGKILL`) for stuck jobs.
  - Parsing runs strictly offline (`NO_EXTERNAL_NETWORK` guard context during parsing + deterministic analyzers; outbound calls permitted only in `enriching` through SSRF-gated providers).
  - When `store_raw_email=false` (globally or per-tenant), the API writes bytes to a restricted ephemeral staging path outside persistent `tenants/{id}` or passes a short-lived staging token, and the worker deletes those bytes inside a guaranteed `finally:` block right after parsing completes.

## 4. Per-Tenant Fairness & Backpressure

- Redis maintains per-tenant active + queued tracking keys (`sentinel:tenant:{tenant_id}:inflight`) with atomic Lua/pipeline `INCR` + TTL safety expiration (`WORKER_TENANT_MAX_QUEUED`, `WORKER_TENANT_MAX_CONCURRENT`).
- Exceeding per-tenant queue depth returns HTTP `429 Too Many Requests` (`RATE_LIMIT_EXCEEDED`, `Retry-After`) before creating orphan DB rows or starving other tenants.
- Exceeding per-tenant concurrent worker slots defers or requeues the job cleanly with backoff so one noisy tenant cannot exhaust global worker capacity.

## 5. Provider Resilience & Caching

- **Circuit Breakers (`app/services/resilience.py`):** Per-provider (`threat_intel`, `llm`) state machines (`CLOSED` -> `OPEN` after `N` consecutive failures -> `HALF_OPEN` probe after cooldown) backed by Redis (shared across replicas) or thread-safe in-memory state.
- **Timeouts, Jittered Backoff & Costs:** Configurable request timeouts, bounded retries (`full jitter`), rate-limit header respect, and structured latency/cost metadata logged per enrichment run.
- **Indicator Cache:** Normalized `(provider, indicator_type, normalized_value)` lookup cache with configurable TTL (`THREAT_INTEL_CACHE_TTL_SECONDS`, default `300s`) in Redis/in-memory cache.

## 6. Real-Time Progress & Efficient Polling

- **SSE Stream (`GET /api/v1/investigations/{id}/events`):** Authenticated, tenant-scoped `text/event-stream` emitting compact status JSON (`status`, `attempt_count`, `updated_at`, `error_class`) whenever DB state changes or terminal status is reached, with bounded keepalive heartbeats and max stream duration so connections never leak indefinitely.
- **ETag Polling:** `GET /api/v1/investigations/{id}` and `GET /api/v1/investigations` compute deterministic weak/strong ETags over tenant-scoped state (`id`, `status`, `updated_at`, `verdict`) and honor `If-None-Match` with `304 Not Modified`.

## 7. Load Benchmark (`apps/api/scripts/load_bench.py`)

- Reproducible benchmark script exercising concurrent multi-tenant `.eml` uploads -> Redis/RQ worker drain -> polling completion under configurable concurrency, reporting p50/p95/p99 enqueue latency, end-to-end completion latency, throughput (msg/s), and the measured primary bottleneck.
