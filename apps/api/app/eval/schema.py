"""Typed dataset schema, provenance validation, and near-duplicate leakage prevention."""

from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import re
from typing import Literal

EvalLabel = Literal[
    "benign",
    "spam",
    "phishing",
    "bec",
    "malware_attachment",
    "credential_harvest",
    "other",
]
VALID_EVAL_LABELS: frozenset[str] = frozenset({
    "benign",
    "spam",
    "phishing",
    "bec",
    "malware_attachment",
    "credential_harvest",
    "other",
})


@dataclass(frozen=True)
class EvalSample:
    """One labeled RFC 5322 sample with explicit provenance and license metadata."""

    sample_id: str
    source: str
    label: EvalLabel
    category_tags: tuple[str, ...]
    provenance: str
    license: str
    raw_eml: bytes
    metadata: dict[str, str] = field(default_factory=dict)

    @property
    def is_threat(self) -> bool:
        """Return True for actionable threat classes (phishing, bec, malware_attachment, credential_harvest)."""
        return self.label in {"phishing", "bec", "malware_attachment", "credential_harvest"}

    @property
    def is_non_benign(self) -> bool:
        """Return True for anything outside strictly benign mail (including spam)."""
        return self.label != "benign"

    @property
    def target_4class(self) -> str:
        """Map rich dataset labels onto SENTINEL's 4 verdict classes."""
        if self.label == "benign":
            return "BENIGN"
        if self.label in {"spam", "other"}:
            return "SUSPICIOUS"
        if self.label in {"phishing", "credential_harvest", "bec"}:
            return "PHISHING"
        return "MALICIOUS"


def near_duplicate_fingerprint(sample: EvalSample) -> str:
    """Compute a normalized text/header fingerprint to eliminate near-duplicates across splits."""
    decoded = sample.raw_eml.decode("utf-8", errors="ignore").lower()
    # Strip variable numeric markers and MIME boundaries so templated copies collapse together.
    lines = []
    for line in decoded.splitlines():
        if line.startswith(("message-id:", "date:", "--=_", "boundary=")):
            continue
        lines.append(line)
    normalized = re.sub(r"\b[0-9a-f]{6,}\b|\d+", "#", "\n".join(lines))
    normalized = re.sub(r"\s+", " ", normalized).strip()
    return hashlib.sha256(f"{normalized}".encode("utf-8")).hexdigest()


def deduplicate_and_split(
    samples: list[EvalSample],
    *,
    seed: int = 42,
) -> tuple[dict[str, list[EvalSample]], dict[str, int]]:
    """Remove near-duplicates across all samples and produce stratified train/val/test splits."""
    import random

    seen_fp: set[str] = set()
    unique: list[EvalSample] = []
    dup_count = 0
    for sample in samples:
        if not sample.license.strip() or not sample.provenance.strip():
            raise ValueError(f"Sample {sample.sample_id!r} missing mandatory license or provenance")
        if sample.label not in VALID_EVAL_LABELS:
            raise ValueError(f"Sample {sample.sample_id!r} has invalid label {sample.label!r}")
        fp = near_duplicate_fingerprint(sample)
        if fp in seen_fp:
            dup_count += 1
            continue
        seen_fp.add(fp)
        unique.append(sample)

    by_stratum: dict[str, list[EvalSample]] = {}
    for sample in unique:
        key = f"{sample.label}:{'|'.join(sorted(sample.category_tags))}"
        by_stratum.setdefault(key, []).append(sample)

    rng = random.Random(seed)  # noqa: S311
    splits: dict[str, list[EvalSample]] = {"train": [], "val": [], "test": []}
    for _stratum, group in sorted(by_stratum.items()):
        ordered = list(group)
        rng.shuffle(ordered)
        n = len(ordered)
        if n == 1:
            splits["test"].append(ordered[0])
            continue
        if n == 2:
            splits["train"].append(ordered[0])
            splits["test"].append(ordered[1])
            continue
        n_test = max(1, round(n * 0.25))
        n_val = max(1, round(n * 0.25))
        if n_test + n_val >= n:
            n_test = 1
            n_val = 1
        n_train = n - n_test - n_val
        splits["train"].extend(ordered[:n_train])
        splits["val"].extend(ordered[n_train : n_train + n_val])
        splits["test"].extend(ordered[n_train + n_val :])

    for split_list in splits.values():
        rng.shuffle(split_list)

    stats = {
        "total_input": len(samples),
        "near_duplicates_removed": dup_count,
        "total_unique": len(unique),
        "train": len(splits["train"]),
        "val": len(splits["val"]),
        "test": len(splits["test"]),
    }
    return splits, stats
