"""Reproducible Phase 4 load benchmark measuring API enqueue and RQ worker drain throughput/latency."""

from __future__ import annotations

import argparse
from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict, dataclass
import json
import math
import os
from pathlib import Path
import platform
import sys
import tempfile
import time

API_ROOT = Path(__file__).resolve().parents[1]
if str(API_ROOT) not in sys.path:
    sys.path.insert(0, str(API_ROOT))


@dataclass
class BenchMetrics:
    hardware: dict[str, str | int]
    config: dict[str, str | int | bool]
    worker_preload_ms: float
    enqueue_throughput_rps: float
    enqueue_p50_ms: float
    enqueue_p95_ms: float
    enqueue_p99_ms: float
    worker_throughput_mps: float
    worker_cold_first_job_ms: float
    worker_warm_p50_ms: float
    worker_warm_p95_ms: float
    worker_warm_p99_ms: float
    end_to_end_total_seconds: float
    completed_count: int
    failed_count: int


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    if len(sorted_vals) == 1:
        return round(sorted_vals[0], 2)
    idx = (pct / 100.0) * (len(sorted_vals) - 1)
    lo = math.floor(idx)
    hi = min(len(sorted_vals) - 1, lo + 1)
    frac = idx - lo
    val = sorted_vals[lo] + (sorted_vals[hi] - sorted_vals[lo]) * frac
    return round(val, 2)


def _sample_eml(index: int) -> bytes:
    return (
        "From: notice@paypa1-example.test\r\n"
        f"To: analyst-{index}@bench.test\r\n"
        f"Subject: Load Bench Verification #{index}\r\n"
        "Authentication-Results: mx.example; spf=fail; dkim=fail; dmarc=fail\r\n"
        "MIME-Version: 1.0\r\n"
        "Content-Type: text/plain; charset=utf-8\r\n"
        "\r\n"
        f"Urgent password verification notice #{index}: https://paypa1-example.test/login?i={index}\r\n"
    ).encode("utf-8")


def run_inprocess_benchmark(*, count: int, concurrency: int, preload_worker: bool = True) -> BenchMetrics:
    """Run an end-to-end API (202 queued) + RQ SimpleWorker drain benchmark in isolated temp dirs."""
    os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
    os.environ.setdefault("OMP_NUM_THREADS", "1")
    os.environ.setdefault("DEMO_MODE", "false")
    os.environ.setdefault("AUTH_ENFORCE", "true")

    import fakeredis
    from fastapi.testclient import TestClient
    from rq import Queue, SimpleWorker
    from rq.job import Job
    from sqlalchemy import create_engine, text
    from sqlalchemy.orm import sessionmaker

    from app.core.auth import generate_api_key
    from app.core.config import settings
    from app.db.base import Base
    from app.db.session import get_db
    from app.main import app
    from app.models.api_key import ApiKeyRecord
    from app.models.investigation import Investigation
    from app.models.tenant import Organization
    from app.services.artifact_storage import LocalArtifactStorage
    from app.services.queue import set_test_redis_client
    from app.services.worker_tasks import set_worker_session_factory
    from app.worker import preload_worker_runtime

    preload_ms = 0.0
    if preload_worker:
        preload_t0 = time.perf_counter()
        preload_worker_runtime()
        preload_ms = round((time.perf_counter() - preload_t0) * 1000.0, 2)

    with tempfile.TemporaryDirectory(prefix="sentinel-bench-") as tmp_dir:
        tmp_path = Path(tmp_dir)
        engine = create_engine(
            f"sqlite:///{tmp_path / 'bench.db'}",
            connect_args={"check_same_thread": False, "timeout": 30.0},
        )
        with engine.begin() as conn:
            conn.execute(text("PRAGMA journal_mode=WAL"))
        Base.metadata.create_all(engine)
        Session = sessionmaker(bind=engine, autocommit=False, autoflush=False)

        def _override_get_db():
            db = Session()
            try:
                yield db
            finally:
                db.close()

        fake_redis = fakeredis.FakeRedis()
        app.dependency_overrides[get_db] = _override_get_db
        import app.main as app_main

        from app.core.limiter import limiter

        app_main.engine = engine
        app_main.storage = LocalArtifactStorage(str(tmp_path / "uploads"))
        settings.DEMO_MODE = False
        settings.AUTH_ENFORCE = True
        settings.ADMIN_API_KEY = ""
        settings.ANALYST_API_KEY = ""
        settings.VIEWER_API_KEY = ""
        settings.API_AUTH_KEY = ""
        settings.REDIS_URL = "redis://:bench-redis-secret-2026@localhost:6379/0"
        settings.JOB_QUEUE_MODE = "redis"
        settings.JOB_QUEUE_NAME = "sentinel-bench"
        settings.RATE_LIMIT_ENABLED = False
        limiter.enabled = False
        settings.WORKER_TENANT_MAX_QUEUED = max(100, count + 10)
        settings.THREAT_MEMORY_PATH = str(tmp_path / "memory.json")
        set_test_redis_client(fake_redis)
        set_worker_session_factory(Session)

        raw_key, pfx, key_hash = generate_api_key()
        with Session() as db:
            db.add(Organization(id="org-bench", slug="bench", name="Bench", is_active=True, store_raw_email=True))
            db.flush()
            db.add(
                ApiKeyRecord(
                    tenant_id="org-bench",
                    name="bench-analyst",
                    role="analyst",
                    key_prefix=pfx,
                    key_hash=key_hash,
                    is_active=True,
                )
            )
            db.commit()

        enqueue_latencies_ms: list[float] = []
        created_ids: list[str] = []
        e2e_start = time.perf_counter()

        try:
            with TestClient(app) as client:
                # Warm app lifespan once cleanly, then run concurrent uploads safely.
                if client.get("/health").status_code != 200:
                    raise RuntimeError("Benchmark app health check failed")

                def _post_one(idx: int) -> tuple[float, str]:
                    local_client = TestClient(app)
                    t0 = time.perf_counter()
                    resp = local_client.post(
                        "/api/v1/investigations",
                        files={"file": (f"bench-{idx}.eml", _sample_eml(idx), "message/rfc822")},
                        headers={"X-API-Key": raw_key},
                    )
                    dt = (time.perf_counter() - t0) * 1000.0
                    local_client.close()
                    if resp.status_code != 202:
                        raise RuntimeError(f"Expected 202 queued response, got {resp.status_code}: {resp.text}")
                    return dt, str(resp.json()["id"])

                enq_start = time.perf_counter()
                with ThreadPoolExecutor(max_workers=max(1, concurrency)) as pool:
                    for dt_ms, inv_id in pool.map(_post_one, range(count)):
                        enqueue_latencies_ms.append(dt_ms)
                        created_ids.append(inv_id)
                enq_elapsed = max(1e-6, time.perf_counter() - enq_start)

                # Drain queued RQ jobs and inspect RQ started_at/ended_at for per-job cold/warm latency.
                q = Queue(settings.JOB_QUEUE_NAME, connection=fake_redis)
                job_ids = list(q.get_job_ids())
                worker = SimpleWorker([q], connection=fake_redis)
                worker_latencies_ms: list[float] = []
                drain_start = time.perf_counter()
                worker.work(burst=True, logging_level="WARNING")
                drain_elapsed = max(1e-6, time.perf_counter() - drain_start)
                for jid in job_ids:
                    finished = Job.fetch(jid, connection=fake_redis)
                    if finished.started_at and finished.ended_at:
                        worker_latencies_ms.append(
                            (finished.ended_at - finished.started_at).total_seconds() * 1000.0
                        )
                e2e_elapsed = time.perf_counter() - e2e_start

            with Session() as db:
                rows = db.query(Investigation).filter(Investigation.id.in_(created_ids)).all()
                completed = sum(1 for r in rows if r.status in {"completed", "partial"})
                failed = sum(1 for r in rows if r.status == "failed")
        finally:
            set_worker_session_factory(None)
            set_test_redis_client(None)
            app.dependency_overrides.clear()
            engine.dispose()

        sorted_enq = sorted(enqueue_latencies_ms)
        warm_jobs = sorted(worker_latencies_ms[1:]) if len(worker_latencies_ms) > 1 else sorted(worker_latencies_ms)
        return BenchMetrics(
            hardware={
                "machine": platform.machine(),
                "python": platform.python_version(),
                "cpu_count": os.cpu_count() or 1,
                "mode": "inprocess-sqlite-fakeredis-rq",
            },
            config={"count": count, "concurrency": concurrency, "preload_worker": preload_worker},
            worker_preload_ms=preload_ms,
            enqueue_throughput_rps=round(count / enq_elapsed, 2),
            enqueue_p50_ms=_percentile(sorted_enq, 50.0),
            enqueue_p95_ms=_percentile(sorted_enq, 95.0),
            enqueue_p99_ms=_percentile(sorted_enq, 99.0),
            worker_throughput_mps=round(count / drain_elapsed, 2),
            worker_cold_first_job_ms=round(worker_latencies_ms[0], 2) if worker_latencies_ms else 0.0,
            worker_warm_p50_ms=_percentile(warm_jobs, 50.0),
            worker_warm_p95_ms=_percentile(warm_jobs, 95.0),
            worker_warm_p99_ms=_percentile(warm_jobs, 99.0),
            end_to_end_total_seconds=round(e2e_elapsed, 3),
            completed_count=completed,
            failed_count=failed,
        )


def main() -> None:
    parser = argparse.ArgumentParser(description="SENTINEL Phase 4 reproducible load benchmark")
    parser.add_argument("--count", type=int, default=20, help="Number of .eml messages to enqueue and drain")
    parser.add_argument("--concurrency", type=int, default=4, help="Concurrent API upload threads")
    parser.add_argument(
        "--no-preload-worker",
        action="store_true",
        help="Skip parent-process ML model preloading to measure cold worker start cost",
    )
    args = parser.parse_args()
    metrics = run_inprocess_benchmark(
        count=max(1, args.count),
        concurrency=max(1, args.concurrency),
        preload_worker=not args.no_preload_worker,
    )
    print(json.dumps(asdict(metrics), indent=2))


if __name__ == "__main__":
    main()
