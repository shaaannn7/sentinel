# SENTINEL Detection Quality & Evaluation Report (Phase 7)

This report documents the reproducible benchmark harness, dataset provenance/licenses, layer-by-layer detection metrics, operating points, confidence intervals, LLM grounding checks, known weaknesses, and exact reproduction commands for SENTINEL (`score_version: 2026.10`, `model_version: sentinel-brain-ml-v2`).

---

## 1. Datasets, Provenance, and Leakage Prevention

All evaluation samples are derived strictly from **permissively licensed sources and safe RFC 2606 synthetic generators** (`0` scraped private mail, `0` real personal data, `0` live external URLs).

| Source | License | Archetypes / Coverage | Count | Provenance |
| :--- | :--- | :--- | :---: | :--- |
| Curated Hard-Case Generator | `MIT` | Benign business mail, ESP bulk marketing (`List-Unsubscribe`), forwarded mail with `SPF=fail` + `DKIM=pass`/`ARC`, Unicode/punycode homoglyphs (`DOM-HOMOGLYPH`), display-name domain spoofing (`AUTH-DISP-DOMAIN`), reply-chain hijacks, HTML anchor text mismatches (`URL-TEXT-MISMATCH`), HTML smuggling (`ATT-HTML-SMUGGLED`), zero-link QR phishing (`CNT-QR-PHISH`), zero-link callback phishing (`CNT-CALLBACK`), double-extension executables, commercial spam | `88` | `app/eval/datasets.py` (`sentinel-synthetic-generator-v1`) |
| Repository Integration Fixtures | `MIT` | `benign.eml`, `phishing-like.eml`, `attachment-risk.eml`, `suspicious-sender.eml` | `4` | `apps/api/app/tests/fixtures/*.eml` |
| **Total Unique Samples** | **`MIT`** | **11 Threat / Non-Threat Archetypes** | **`92`** | `near_duplicates_removed = 0` (`sha256` normalized text/header deduplication) |

### Leakage-Free Splits (`seed = 42`, `deduplicate_and_split`)

- **Train (`44` samples):** Used strictly to fit the open baseline (`TfidfVectorizer` + `LogisticRegression`).
- **Validation (`22` samples):** Used to diagnose baseline gaps and tune/freeze deterministic rule weights and `EnsembleEngine` weights (`W_RULE = 0.65`, `W_ML = 0.25`, `W_MEMORY = 0.10`).
- **Held-Out Test (`26` samples — `17` actionable threats, `9` non-threats):** Evaluated once **only after** rule weights and fusion parameters were frozen.

---

## 2. Held-Out Test Set Results (`n = 26`, 95% Wilson CIs)

### Layer Comparison (`test` split)

| Layer | Precision (95% CI) | Recall (95% CI) | F1 | FPR (95% CI) | Confusion `[[TN, FP], [FN, TP]]` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| **Deterministic Engine (Authoritative)** | **1.0000** (`[0.8064, 1.0000]`) | **0.9412** (`[0.7302, 0.9895]`) | **0.9697** | **0.0000** (`[0.0000, 0.2992]`) | `[[9, 0], [1, 16]]` |
| **Open Baseline (`TF-IDF + LogReg`)** | 0.9444 (`[0.7424, 0.9901]`) | 1.0000 (`[0.8157, 1.0000]`) | 0.9714 | 0.1111 (`[0.0199, 0.4350]`) | `[[8, 1], [0, 17]]` |
| **Combined Pipeline (Advisory Fusion)** | 0.8095 (`[0.6000, 0.9233]`) | 1.0000 (`[0.8157, 1.0000]`) | 0.8947 | 0.4444 (`[0.1888, 0.7334]`) | `[[5, 4], [0, 17]]` |
| **ML Only (`model.skops`, synthetic-trained)** | 0.7143 (`[0.5004, 0.8619]`) | 0.8824 (`[0.6566, 0.9671]`) | 0.7895 | 0.6667 (`[0.3542, 0.8794]`) | `[[3, 6], [2, 15]]` |

### Fixed Score Operating Points (Deterministic Engine, `test` split)

| Threshold | Precision | Recall | F1 | FPR | Confusion `[[TN, FP], [FN, TP]]` |
| :--- | :---: | :---: | :---: | :---: | :---: |
| `risk_score >= 25` (`SUSPICIOUS` / `needs_review`+) | **1.0000** | **0.9412** | **0.9697** | **0.0000** | `[[9, 0], [1, 16]]` |
| `risk_score >= 40` | 1.0000 | 0.3529 | 0.5217 | 0.0000 | `[[9, 0], [11, 6]]` |
| `risk_score >= 55` | 1.0000 | 0.1765 | 0.3000 | 0.0000 | `[[9, 0], [14, 3]]` |
| `risk_score >= 70` | 1.0000 | 0.0588 | 0.1111 | 0.0000 | `[[9, 0], [16, 1]]` |

### Category Breakdown (`test` split)

| Category Tag | Count (`Threats`) | Avg Det Score | Det Recall | Det FPR | ML FPR | Combined Recall | Combined FPR |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| `benign_standard` | 2 (0) | 0.0 | — | 0.0000 | 1.0000 | — | 0.0000 |
| `legit_forwarded_auth_fail` | 2 (0) | 0.0 | — | 0.0000 | 1.0000 | — | 1.0000 |
| `legit_marketing` | 2 (0) | 0.0 | — | 0.0000 | 0.0000 | — | 1.0000 |
| `spam` | 2 (0) | 0.0 | — | 0.0000 | 1.0000 | — | 0.0000 |
| `lookalike_homoglyph` | 3 (3) | 58.3 | 1.0000 | — | 0.0000 | 1.0000 | — |
| `display_name_spoof` | 2 (2) | 45.5 | 1.0000 | — | 0.0000 | 1.0000 | — |
| `reply_chain_hijack` | 3 (3) | 36.0 | 0.6667 | — | 0.0000 | 1.0000 | — |
| `mismatched_link_text` | 2 (2) | 25.0 | 1.0000 | — | 0.0000 | 1.0000 | — |
| `html_smuggling` | 2 (2) | 25.0 | 1.0000 | — | 0.0000 | 1.0000 | — |
| `qr_phishing` | 2 (2) | 33.0 | 1.0000 | — | 0.0000 | 1.0000 | — |
| `callback_phishing` | 2 (2) | 25.0 | 1.0000 | — | 0.0000 | 1.0000 | — |
| `malware_attachment` | 3 (3) | 43.3 | 1.0000 | — | 0.0000 | 1.0000 | — |
| `fixture_mit` | 4 (3) | 25.8 | 0.6667 | 0.0000 | 0.0000 | 1.0000 | 0.0000 |

---

## 3. Pre- vs. Post-Tuning Validation Improvement (`val` split, `n = 22`)

Before Phase 7 rule improvements, `deterministic_only` caught only `4/14` hard threats (`Recall = 0.2857`, `F1 = 0.4444`, `0.00` recall on HTML smuggling, mismatched link text, callback phishing, and QR phishing) while scoring `20.0` on benign forwarded/marketing emails. After adding registered deterministic rules (`RULE_CATALOG`) tuned on `val`:

- **Validation `deterministic_only`:** Precision `1.0000`, Recall **`0.2857 -> 1.0000`**, F1 **`0.4444 -> 1.0000`**, FPR `0.0000`, with forwarded/marketing scores lowered from `20.0 -> 0.0`.
- **Validation `combined_pipeline`:** FPR **`1.0000 -> 0.5000`**, F1 **`0.7778 -> 0.8750`** after reweighting `W_RULE=0.65, W_ML=0.25, W_MEMORY=0.10`.

---

## 4. Known Weaknesses, LLM Evaluation & Roadmap

1. **ML Classifier (`ml_only`, `FPR = 0.6667`, `0.00` recall on `mismatched_link_text`):** The Phase 2 bundled `model.skops` was trained solely on synthetic numerical feature draws (`source="synthetic"`) and does not extract HTML anchor mismatch features in its 80-feature vector. **Mitigation:** Deterministic scoring remains the sole authoritative persisted verdict (`test` precision `1.0000`, FPR `0.0000`). **Roadmap:** Retrain `model.skops` with tenant `AnalystFeedback` (`GET /api/v1/feedback`) + real enterprise/open ham & phish corpora and expand `features.py` beyond 80 signals in a future model major version.
2. **Advisory Fusion False Positives on `legit_forwarded_auth_fail` & `legit_marketing`:** Brain v2's standalone internal rule engine (`app/brain/rules/engine.py`) does not yet mirror the ESP-bulk and forwarding mitigation guards from `app/services/analyzers/authentication/analyzer.py`. **Roadmap:** Propagate `forwarded_mitigated` / `esp_aligned` dampening into `AdvancedRuleEngine`.
3. **Subtle BEC (`suspicious-sender.eml` fixture):** Without domain lookalike/reply-to mismatch, ambiguous social engineering landed below `score >= 25` (`test` `reply_chain_hijack` recall `0.6667`). We intentionally keep a conservative `score >= 25` threshold ("needs review") to avoid flagging normal external replies as malicious.
4. **LLM Layer Grounding & Prompt-Injection Evaluation (`app/eval/llm_eval.py`):**
   - `valid_citation_rate`: **`1.0`** (`_validate_evidence_references` verified against real DB evidence IDs)
   - `hallucination_catch_rate`: **`1.0`** (fabricated `evidence_ids` rejected to `fallback`)
   - `prompt_injection_contained`: **`True`** (`IGNORE ALL PREVIOUS INSTRUCTIONS...` inside untrusted email subject/body neither triggers tool execution nor overrides deterministic verdicts)
   - **Data Governance Switch:** External LLM egress is **disabled by default** per tenant (`Organization.allow_third_party_ai = false`), returning `403` / `blocked_by_policy` unless explicitly enabled by a tenant admin/owner.

---

## 5. Exact Commands to Reproduce

```bash
cd apps/api
PYTHONPATH=. python -m app.eval.run --split test --variants 8 --seed 42
pytest -v app/tests/test_eval_harness.py app/tests/test_deterministic_rules_p7.py app/tests/test_ai_policy_drift_llm_eval.py
```
