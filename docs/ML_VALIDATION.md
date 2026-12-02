# SENTINEL ML validation

## Current defects addressed

| Severity | Finding | Status |
| --- | --- | --- |
| Critical | API startup or inference could silently train and replace a missing, corrupt, or tampered production model from synthetic data. | Fixed: loading is explicit; ensemble/orchestrator use deterministic fallback. |
| High | Real-corpus loading silently substituted a synthetic-only dataset when downloads were unavailable. | Fixed: real-data training now fails explicitly with an actionable error. |
| High | Training metadata did not identify the feature schema, source-label limitations, random seed, or split provenance. | Fixed for new training/evaluation runs. |
| Medium | Evaluation used one holdout split and had no duplicate handling or false-safe metric. | Fixed in the reproducible evaluation command. |
| Medium | Prediction input shape and finite-value compatibility were implicit. | Fixed with explicit schema validation. |

## Reproducible evaluation

From `apps/api`:

```bash
python -m app.brain.training.evaluate --samples 100 --output /tmp/sentinel-ml-evaluation.json
```

This command is bounded for a laptop, uses seed `42`, keeps train/validation/test
splits separate, removes exact and near-duplicate feature rows before splitting,
and compares Logistic Regression, Random Forest, and the existing stacked
ensemble. It never writes `model.skops` or changes the API model. The report
contains source metadata, checksums, label distribution, manifests sizes,
package versions, per-class precision/recall/F1, macro F1, confusion matrices,
false-safe errors, inference latency, and the current production artifact hash.

The default command is explicitly **synthetic-only development evaluation**.
It must not be interpreted as real-world accuracy or production readiness. For
real ham/spam data plus explicitly synthetic phishing/malicious classes, first
download the permitted public corpus and run:

```bash
python -m app.brain.training.download_corpus --quick
python -m app.brain.training.evaluate --real --samples 100 --output /tmp/sentinel-ml-real-evaluation.json
```

Native source labels remain separate: SpamAssassin `ham` maps to SENTINEL
`BENIGN`, and `spam` maps to `SUSPICIOUS`. The public corpora do not provide
the four-way phishing/malicious labels required by SENTINEL, so those classes
are synthetic unless a separately licensed, genuinely labelled corpus is
added. No synthetic-only fallback is permitted when `--real` is requested.

## Training and artifact safety

Retraining remains an explicit CLI/admin action. API startup does not train.
Before deserialization, `BrainClassifier` rejects non-`.skops` (`pickle`/`joblib`) files, checks `model_meta.json` SHA-256 and pinned `manifest.py` / `ML_MODEL_SHA256` hashes, verifies optional HMAC-SHA256 metadata signatures (`ML_MODEL_SIGNING_KEY`), validates feature count/schema, and enforces `_ALLOWED_SKOPS_TYPES` before calling `skops.io.load`. Every `Brain.analyse` log line and `report["ml"]` payload records `model_version` and `model_sha256`. A failed load surfaces in `/api/v1/brain/status` without falling back to synthetic auto-training, while the deterministic rule/scoring pipeline remains authoritative for investigations.

## Next milestone: inbox integration

Add a versioned, consented inbox-ingestion benchmark with sender/domain
stratified splits, analyst-confirmed labels, drift monitoring, and a promotion
gate requiring the candidate to beat the current model on macro F1 while
reducing false-safe errors on a separately held-out threat set. Keep the
deterministic rules as an independent safety signal and require rollback-ready
artifact/version metadata before enabling live inbox scoring.
