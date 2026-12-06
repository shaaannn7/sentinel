"""Tests for P7-00 evaluation harness: schema validation, near-dup leakage prevention, and honest metrics."""

from __future__ import annotations

import pytest

from app.eval.datasets import build_curated_benchmark_dataset
from app.eval.metrics import evaluate_splits
from app.eval.schema import EvalSample, deduplicate_and_split


def test_dataset_schema_and_near_duplicate_split_prevents_leakage():
    """Deduplication strips identical/near-identical variants before splitting into train/val/test."""
    samples = build_curated_benchmark_dataset(variants_per_archetype=6)
    base_len = len(samples)
    # Inject near-duplicates differing only by Message-ID / numeric ID
    dup1 = EvalSample(
        sample_id="dup-1",
        source=samples[0].source,
        label=samples[0].label,
        category_tags=samples[0].category_tags,
        provenance=samples[0].provenance,
        license=samples[0].license,
        raw_eml=samples[0].raw_eml.replace(b"Alice", b"Alice") + b"\n",
    )
    samples_with_dup = [*samples, dup1]
    splits, stats = deduplicate_and_split(samples_with_dup, seed=42)

    assert stats["total_input"] == base_len + 1
    assert stats["near_duplicates_removed"] >= 1
    assert len(splits["train"]) > 0
    assert len(splits["val"]) > 0
    assert len(splits["test"]) > 0

    train_ids = {s.sample_id for s in splits["train"]}
    val_ids = {s.sample_id for s in splits["val"]}
    test_ids = {s.sample_id for s in splits["test"]}
    assert train_ids.isdisjoint(val_ids)
    assert train_ids.isdisjoint(test_ids)
    assert val_ids.isdisjoint(test_ids)

    missing_license = EvalSample(
        sample_id="bad-1",
        source="unknown",
        label="benign",
        category_tags=("benign",),
        provenance="",
        license="",
        raw_eml=b"Subject: hi\n\nhi",
    )
    with pytest.raises(ValueError, match="license or provenance"):
        deduplicate_and_split([missing_license])


def test_evaluation_harness_reports_layers_operating_points_cis_and_categories():
    """Verify evaluation metrics compute deterministic, ML, combined, baseline, CIs, and hard categories."""
    samples = build_curated_benchmark_dataset(variants_per_archetype=5)
    splits, _ = deduplicate_and_split(samples, seed=42)
    report = evaluate_splits(splits["train"], splits["val"])

    assert report["sample_count"] == len(splits["val"])
    assert set(report["layers"].keys()) == {
        "deterministic_only",
        "ml_only",
        "combined_pipeline",
        "open_baseline_tfidf_logreg",
    }
    det = report["layers"]["deterministic_only"]
    assert 0.0 <= det["precision"] <= 1.0
    assert 0.0 <= det["recall"] <= 1.0
    assert len(det["precision_ci95"]) == 2
    assert det["precision_ci95"][0] <= det["precision"] <= det["precision_ci95"][1]
    assert set(report["operating_points"].keys()) == {
        "score>=25",
        "score>=40",
        "score>=55",
        "score>=70",
    }
    for required_cat in (
        "legit_marketing",
        "legit_forwarded_auth_fail",
        "lookalike_homoglyph",
        "display_name_spoof",
        "mismatched_link_text",
        "html_smuggling",
        "qr_phishing",
        "callback_phishing",
    ):
        assert required_cat in report["by_category"]
