# Executed ML validation report

> **Historical Baseline Note:** The run recorded below reflects the pre-uplift synthetic evaluation against the legacy `model.joblib` hash. Current production artifacts use `apps/api/app/brain/ml/model.skops` pinned in `apps/api/app/brain/ml/manifest.py`; real-world benchmark evaluation is scheduled in **Phase 7**.

Command executed from `apps/api`:

```bash
python -m app.brain.training.evaluate --samples 20 --output /tmp/sentinel-ml-evaluation-final.json
```

This was an **offline synthetic-only evaluation**, not a production-readiness
claim. Dataset checksum:
`6c7f530e9c37da34092620b126c8c62993221565f99111fedc699fad19517322`.
The dataset contained 20 examples per SENTINEL class, with zero exact or near
duplicates removed. Seed was `42`; split sizes were train `48`, validation
`16`, and held-out test `16`. The production artifact hash observed during
the run was
`e52e05c55df18d834b55ccbdbf8da5b511e55135d7c7198973f37b857e3c485e`.

| Candidate | Test macro F1 | False-safe errors | Inference ms/sample |
| --- | ---: | ---: | ---: |
| Logistic Regression | 1.0000 | 0 | 0.0278 |
| Random Forest | 1.0000 | 0 | 0.5005 |
| Existing stacked ensemble | 1.0000 | 0 | 3.5674 |

All three candidates produced a perfect score on this small synthetic test
set, which is expected from the generator's separable patterns and is not
evidence of real-world accuracy. No production model replacement was made.
The next valid experiment is the `--real` path after a successful permitted
corpus download; that run will report native ham/spam labels separately from
synthetic phishing/malicious examples and will fail rather than silently
substitute synthetic-only data if the corpus is unavailable.
