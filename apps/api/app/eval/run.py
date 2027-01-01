"""Reproducible CLI runner for SENTINEL Phase 7 detection and LLM evaluation."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import sys
from typing import Any

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.db.base import Base
from app.eval.datasets import build_curated_benchmark_dataset
from app.eval.llm_eval import evaluate_llm_layer
from app.eval.metrics import evaluate_splits
from app.eval.schema import deduplicate_and_split
from app.models.tenant import Organization


def run_benchmark(*, variants: int = 8, split: str = "test", seed: int = 42) -> dict[str, Any]:
    """Build curated dataset, prevent leakage, evaluate frozen models on chosen split + LLM eval."""
    samples = build_curated_benchmark_dataset(variants_per_archetype=variants)
    splits, split_stats = deduplicate_and_split(samples, seed=seed)
    eval_target = splits["test"] if split == "test" else splits["val"]
    det_report = evaluate_splits(splits["train"], eval_target)
    det_report.pop("records", None)

    engine = create_engine("sqlite://", connect_args={"check_same_thread": False})
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine, autocommit=False, autoflush=False)
    with Session() as db:
        db.add(Organization(id="eval-org", slug="eval", name="Eval", is_active=True))
        db.flush()
        llm_report = evaluate_llm_layer(db, "eval-org")
    engine.dispose()

    return {
        "split": split,
        "seed": seed,
        "variants_per_archetype": variants,
        "split_stats": split_stats,
        "detection": det_report,
        "llm_eval": llm_report,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run reproducible SENTINEL detection & LLM benchmark.")
    parser.add_argument("--split", choices=("val", "test"), default="test")
    parser.add_argument("--variants", type=int, default=8)
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--out", default="", help="Optional path to write JSON evaluation report.")
    args = parser.parse_args(argv)

    result = run_benchmark(variants=args.variants, split=args.split, seed=args.seed)
    serialized = json.dumps(result, indent=2)
    if args.out:
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(serialized + "\n", encoding="utf-8")
    print(serialized)
    return 0


if __name__ == "__main__":
    sys.exit(main())
