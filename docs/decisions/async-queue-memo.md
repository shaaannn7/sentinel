# Phase 4 Decision Record: Durable Job Queue & Compatibility Choices

## Decision 1: Job Queue Library (`rq==3.0.1`)

- **Context:** Analysis (`parse_email`, deterministic analyzers, and Brain v2 `skops` inference) runs synchronously inside HTTP upload/analyze request handlers. Phase 4 requires a durable Redis-backed job queue supporting retries with backoff, hard wall-clock timeouts, a dead-letter queue (DLQ), requeue controls, and process-isolated execution for risky email/archive parsing. SENTINEL already pins `redis==6.4.0` in `apps/api/requirements.txt` and `requirements.lock`.
- **Choice:** Adopt **RQ (`rq==3.0.1`, BSD-3-Clause)** with dedicated worker processes (`apps/api/app/worker.py`) and `fakeredis` (MIT, dev/test dependency only) for deterministic queue testing.
- **Reasons:**
  1. **Native compatibility & license hygiene:** `rq==3.0.1` supports `redis>=5.0.1` cleanly without downgrading pinned `redis==6.4.0` (verified via pip resolution; minimal transitive footprint: `croniter`, `python-dateutil`, `tzdata`), under a permissive `BSD-3-Clause` license compatible with `MIT`.
  2. **Alignment with synchronous SQLAlchemy & ML stack:** SENTINEL's SQLAlchemy 2.0 ORM repository layer, email/archive parser, and `scikit-learn`/`skops` classifier are synchronous CPU/DB workloads. RQ executes synchronous workers cleanly without forcing an async/sync bridge across session pools.
  3. **Built-in process isolation, kill timeouts, retries & DLQ:** `rq.Worker` isolates every job in a dedicated child OS process (`fork()` on Linux) enabling Linux `resource.setrlimit` CPU/memory caps and hard OS timeout termination (`SIGALRM` -> `SIGKILL`), while preventing Python/C-extension memory bloat from leaking across tenants. Exponential-backoff retries (`Retry`) and DLQ (`FailedJobRegistry` + `requeue()`) ship out of the box.
- **Alternatives Rejected:**
  - **`arq==0.28.0`:** Dry-run resolution requires `redis<6,>=4.2.0` (forcing a downgrade of pinned `redis==6.4.0` -> `5.3.1`), and asyncio workers cannot hard-kill CPU-bound parsing/ML hangs cleanly without building a custom multiprocessing pool on top.
  - **`celery`:** Heavy AMQP/Kombu dependency graph, larger CVE surface, and excessive operational complexity for a Redis-backed single-product deployment.
  - **`dramatiq`:** Extra broker middleware footprint with less direct integration for per-job `RLIMIT` process isolation than `rq.Worker`'s native single-job process lifecycle.
  - **Custom Redis Streams consumer:** Rejected per Section 15 preference for mature, maintained libraries over bespoke queue/visibility-timeout primitives.

## Decision 2: Terminal State Alias (`completed` vs `complete`)

- **Context:** Section 8 lists investigation lifecycle states as `queued`, `parsing`, `analyzing`, `enriching`, `complete`, `failed`, and `partial`, whereas existing `v1` tests (`test_phase1.py`), API callers, CLI output, and `apps/web` (`useInvestigation.ts`) expect `"completed"`.
- **Choice:** Retain `"completed"` as the canonical persisted terminal success status while supporting `?status=complete` as an exact filter alias on `GET /api/v1/investigations`.
- **Reason:** Preserves strict backward compatibility on `/api/v1` and existing client contracts while delivering all Phase 4 lifecycle states (`queued`, `parsing`, `analyzing`, `enriching`, `completed`, `partial`, `failed`).

## Decision 3: Queue Execution Mode (`JOB_QUEUE_MODE = auto | redis | inline`)

- **Context:** Production deployments (Docker Compose, Kubernetes Helm) provision Redis (`REDIS_URL`), whereas local single-user CLI invocations and standalone SQLite tests run without a Redis daemon.
- **Choice:** Introduce `JOB_QUEUE_MODE` defaulting to `"auto"`: resolves to `"redis"` (non-blocking `202 Accepted` upload + RQ enqueue) whenever `REDIS_URL` is configured, and falls back to `"inline"` (executing the exact same state-machine worker pipeline in-process) only when `REDIS_URL` is empty. Explicitly setting `JOB_QUEUE_MODE="redis"` fails closed (`503`) if `REDIS_URL` is missing or unreachable.
- **Reason:** Guarantees async worker execution in every Redis-backed deployment and CI integration test while keeping CLI (`./sentinel`) and legacy no-Redis unit tests intact without broken assumptions.
