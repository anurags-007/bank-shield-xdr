# BANK-SHIELD XDR — Fraud ML Model Cards & Evaluation Governance (`v1.3.0-profile-a-lab`)

**Document ID:** `DOC-31`  
**Phase:** 13 — ML Model Governance & Empirical Evaluation Cards  
**Source Modules:** [`backend/app/fraud/dataset_engine.py`](../backend/app/fraud/dataset_engine.py), [`features.py`](../backend/app/fraud/features.py), [`model_lifecycle.py`](../backend/app/fraud/model_lifecycle.py), [`risk_engine.py`](../backend/app/fraud/risk_engine.py), [`explainability.py`](../backend/app/fraud/explainability.py), [`drift.py`](../backend/app/fraud/drift.py)

> [!CAUTION]
> **Synthetic Performance Caveat:** All precision, recall, PR-AUC, and Brier metrics below were measured on seeded synthetic banking generators (`seed=20261226`, `20261227`). They demonstrate leak-free pipeline correctness and CPU efficiency, **not** detection effectiveness on live customer traffic.

---

## 1. Shared Data, Feature & Leakage Controls

- **Synthetic Scenarios (15 Positive + 4 Hard Legitimate Decoys):** Covers `ATO_TRANSFER`, `UNUSUAL_HIGH_VALUE`, `RAPID_DEPLETION`, `ABNORMAL_VELOCITY`, `NEW_BENEFICIARY_ABUSE`, `UNRECOGNIZED_DEVICE`, `DORMANT_REACTIVATION`, `GEO_ANOMALY`, `SMURFING_SMALL_BURST`, `CORPORATE_ANOMALY`, `EMPLOYEE_ASSISTED`, `APPROVAL_ANOMALY`, `MULE_FLOW_PRELIM`, `AUTH_ANOMALY_TRANSFER`, `MULTI_ACCOUNT_RING`, vs decoys (`LEGIT_HIGH_VALUE`, `LEGIT_NEW_DEVICE`, `LEGIT_CORPORATE_PAYROLL`, `LEGIT_NEW_BENEFICIARY`).
- **Configurable Prevalence:** Tested across `0.1%`, `0.5%`, `1.0%`, and `2.0%` synthetic class imbalance.
- **Point-in-Time Feature Pipeline (`FEATURE_SCHEMA_VERSION = "1.0.0"`, 32 features):** Queries filter strictly `< txn.created_at`. `FORBIDDEN_LEAKAGE_COLUMNS` raises `FeatureLeakageError` if `synthetic_label`, `is_fraud`, `scenario_name`, `analyst_classification`, `executed_at`, or future targets appear.
- **Leak-Free Preprocessing:** `SimpleImputer(strategy="median")` + `StandardScaler()` fit strictly on the chronological `70%` train split (`15%` val / `15%` test + dedicated unseen customer holdout cohort in Phase 5+ evaluation).
- **Non-Bypass Fail-Safe:** ML never alters account balances (`BigInteger` paise). When `model_status != ACTIVE`, artifact SHA-256 verification fails, or `simulate_model_failure=true` is invoked in lab mode, scoring falls back deterministically (`RISK_REVIEW` / `ON_HOLD` + `FRAUD_MODEL_UNAVAILABLE` SIEM event).

---

## 2. Model Card: Platt-Calibrated XGBoost Classifier *(Clean-Install Recommended Default)*

- **Model Family:** `XGBClassifier` (`max_depth=5`, `n_estimators=120`) + sigmoid calibration (`Brier = 0.00025` on standard synthetic split)
- **Intended Use:** Real-time fraud probability estimation inside hybrid 0–100 transaction scoring (`RISK_REVIEW` gate)
- **Observed Test Metrics (`100k` Standard Split, `15,000` test / `300` pos):**
  - Precision: `0.9868` | Recall: `1.0000` | F1: `0.9934` | PR-AUC: `0.9967` | ROC-AUC: `0.9999` | FPR: `0.0003`
  - Single-Row Inference p95 Latency: **`3.68 ms`** (vs `169.81 ms` Random Forest — 46× faster)
  - Serialized Joblib Artifact Size: **`47.36 KB`** (vs `1,026.74 KB` Random Forest — 21× smaller)
- **Explainability:** Exact `shap.TreeExplainer` per-transaction attribution saved in `FraudExplanation` (`top_factors`, `shap_values`, `rule_explanations`, `siem_references`).

---

## 3. Model Card: Random Forest Classifier

- **Model Family:** `RandomForestClassifier` (`n_estimators=100`, `max_depth=10`) calibrated via 3-fold isotonic/sigmoid CV
- **Observed Test Metrics (`100k` Standard Split, `15,000` test / `300` pos):**
  - Precision: `0.9868` | Recall: `1.0000` | F1: `0.9934` | **PR-AUC: `0.9983`** | ROC-AUC: `1.0000` | FPR: `0.0003` | Brier: `0.00025`
  - End-to-End Scoring Pipeline p95 (`bankshield_xdr.db`): `191.34 ms` (well below `500 ms` budget)
- **Channel Slices:** Maintained F1 `>= 0.9800` across `UPI`, `IMPS`, `NEFT`, `RTGS`, and `CORPORATE` slices on synthetic cohort; `0.5%` low-prevalence `small` seed (`20261227`) yielded Precision `1.0000`, Recall `0.7500` (`1 FN`, `0 FP`), PR-AUC `0.9500`.

---

## 4. Model Card: Logistic Regression Baseline & Isolation Forest Unsupervised Detector

- **Logistic Regression (`3-fold Sigmoid`):** Test Precision `0.8855`, Recall `0.9800`, F1 `0.9304`, PR-AUC `0.9919`, FPR `0.0026`, `6.22 ms` p95, `3.47 KB` artifact. Serves as interpretable linear sanity check.
- **Isolation Forest (`n_estimators=100`, Unsupervised):** Test Precision `0.8105`, Recall `0.8267`, PR-AUC `0.8750`, FPR `0.0039`, `32.15 ms` p95. Surfaces novel zero-day anomalies inside hybrid scoring without requiring fraud labels.

---

## 5. Governance, Drift Monitoring & Rollback

- **Drift Triggers ([`drift.py`](../backend/app/fraud/drift.py)):** Tracks Population Stability Index (`PSI`), Jensen-Shannon Divergence (`JS`), and Kolmogorov-Smirnov (`KS`) p-values against training baselines, raising `ModelDriftAlert` + `FRAUD_MODEL_DRIFT_DETECTED` SIEM alerts.
- **Promotion & Rollback (`/api/v1/models/{id}/promote`):** Requires `models:admin` RBAC permission, logs hash-chained `AuditLog`, verifies SHA-256 artifact hash before activation, and supports instant rollback to prior verified versions.
- **Retraining Isolation:** Analyst labels (`AnalystFeedback`) are separated from synthetic ground truth; only rows explicitly flagged `approved_for_retraining=True` enter candidate training pools.
