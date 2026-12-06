"""Dedicated RQ background worker process entrypoint for SENTINEL."""

from __future__ import annotations

import logging
import os

# Enforce single-threaded BLAS/OpenMP inside forked worker processes before sklearn/numpy load.
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
os.environ.setdefault("OMP_NUM_THREADS", "1")
os.environ.setdefault("MKL_NUM_THREADS", "1")

from rq import Worker

from app.core.config import settings, validate_runtime_security
from app.core.logging import setup_logging
from app.db.session import ensure_local_schema
from app.services.queue import get_redis_connection


def main() -> None:
    setup_logging(log_level="INFO")
    logger = logging.getLogger("sentinel.worker")
    ensure_local_schema()
    validate_runtime_security(bind_host=settings.APP_HOST)
    conn = get_redis_connection()
    logger.info(
        "Starting SENTINEL RQ worker on queue=%s (job_timeout=%ss, max_retries=%s)",
        settings.JOB_QUEUE_NAME,
        settings.WORKER_JOB_TIMEOUT_SECONDS,
        settings.WORKER_MAX_RETRIES,
    )
    worker = Worker([settings.JOB_QUEUE_NAME], connection=conn)
    worker.work(with_scheduler=True)


if __name__ == "__main__":
    main()
