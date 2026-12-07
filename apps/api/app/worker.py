"""Dedicated RQ background worker process entrypoint for SENTINEL."""

from __future__ import annotations

import logging
import os

# Enforce single-threaded BLAS/OpenMP inside forked worker processes before sklearn/numpy load.
os.environ.setdefault("OPENBLAS_NUM_THREADS", "1")
os.environ.setdefault("OMP_NUM_THREADS", "1")
os.environ.setdefault("MKL_NUM_THREADS", "1")

from rq import Worker

from app.brain.ml.classifier import BrainClassifier
from app.core.config import settings, validate_runtime_security
from app.core.logging import setup_logging
from app.core.tracing import configure_tracing
from app.db.session import ensure_local_schema
from app.services import worker_tasks  # noqa: F401
from app.services.queue import get_redis_connection


def preload_worker_runtime(logger: logging.Logger | None = None) -> None:
    """Warm read-only verified ML artifacts in parent process before RQ forks child jobs."""
    try:
        clf = BrainClassifier.get()
        if logger is not None:
            logger.info("Preloaded verified ML model version=%s", clf.meta.get("model_version", "unknown"))
    except Exception as exc:
        if logger is not None:
            logger.warning("ML model preload skipped/unavailable (%s)", type(exc).__name__)


def main() -> None:
    setup_logging(
        log_level=settings.LOG_LEVEL,
        json_format=settings.LOG_FORMAT.strip().lower() == "json",
    )
    logger = logging.getLogger("sentinel.worker")
    configure_tracing()
    ensure_local_schema()
    validate_runtime_security(bind_host=settings.APP_HOST)
    preload_worker_runtime(logger)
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
