# BANK-SHIELD XDR — Phase 4: Fraud Intelligence, ML Model Cards, XAI & Benchmark Report

> [!IMPORTANT]
> **Synthetic Data & Non-Certification Notice:** All datasets, feature distributions, scenarios, model metrics, and financial risk estimates in this document were generated using synthetic banking simulations (`seed=20261226`, `20261227`). They must **not** be interpreted as real-world banking accuracy or regulatory compliance readiness.

---

## 1. Fraud Intelligence & Real-Time Risk Scoring Architecture

```text
Banking Transaction Initiated (CREATED -> SUBMITTED -> APPROVED)
       |
       v
Mandatory Banking Security Controls
(Insufficient Funds | Maker-Checker | MFA | Limits | Payload Hash | Idempotency)
       |
       v
Point-in-Time Feature Extraction (< txn.created_at, Zero Future Leakage)
       |
       +--------------------------------------------------+
       |                        |                         |
       v                        v                         v
Deterministic Rules     Supervised Classifier     Unsupervised Anomaly
(FRD-001 .. FRD-008)    (Active SHA-256 Model)    (Deviation Scoring)
       |                        |                         |
       +------------------------+-------------------------+
                                |
                                v
          Hybrid Composite Risk Engine (0 - 100, Versioned Policy)
        Weights (Illustrative): 35% ML Prob | 15% Anomaly | 20% Rules |
           10% Auth/Device | 10% Beneficiary/Account | 10% SIEM/Approval
                                |
                                v
        SHAP Explainable AI Attribution + SIEM Alert Correlation
                                |
         +----------------------+----------------------+
         |                      |                      |
         v                      v                      v
   LOW (0-29)          MEDIUM/HIGH (30-79)      CRITICAL (80-100)
   Record & Eligible   FraudReview Queue        Auto ON_HOLD +
   for Risk Clear      for Analyst Decision     CRITICAL SIEM Alert
```

### Mandatory Non-Bypass Guarantees
- Machine learning **never** modifies ledger balances directly and **never** overrides insufficient funds, maker-checker separation, mandatory MFA, transaction limits, approval expiration, or payload hash integrity.
- **Model Failure Safe State:** When no `ACTIVE` model exists, when artifact SHA-256 verification fails, or when inference fails (`simulate_model_failure=true`), the transaction stays out of automatic execution (`RISK_REVIEW` or `ON_HOLD`), a `HIGH` severity `FRAUD_MODEL_UNAVAILABLE` SIEM security event is emitted, a `FraudReview` ticket is opened, and authorized human review is required.
- **Payload Hash Binding & Reassessment:** Post-submission modifications (`PATCH /transactions/{id}`) mark prior `RiskScore` rows `is_stale=True` and force fresh rescoring before ledger execution.

---

## 2. Synthetic Dataset Engineering & 15 Fraud Scenarios

`backend/app/fraud/dataset_engine.py` provides deterministic dataset generation via `NumPy` (`default_rng(seed)`), persisted with SHA-256 fingerprints in `dataset_versions`:

| Profile | Approx Rows | Accounts | Purpose |
|---|---|---|---|
| `micro` | 1,000 | 150 | Fast CI / unit tests |
| `small` | 5,000 | 400 | Rapid experimentation & sensitivity testing |
| `standard` | 100,000 | 1,500 | Primary 5-model training & evaluation (`70,000` train / `15,000` val / `15,000` test) |
| `advanced` | 500,000–1,000,000 | Scaled | Optional memory-bounded scale testing |

### 15 Labelled Synthetic Fraud Scenarios & Hard Legitimate Decoys
- **Fraud Scenarios (15):** `ATO_TRANSFER`, `UNUSUAL_HIGH_VALUE`, `RAPID_DEPLETION`, `ABNORMAL_VELOCITY`, `NEW_BENEFICIARY_ABUSE`, `UNRECOGNIZED_DEVICE`, `DORMANT_REACTIVATION`, `GEO_ANOMALY`, `SMURFING_SMALL_BURST`, `CORPORATE_ANOMALY`, `EMPLOYEE_ASSISTED`, `APPROVAL_ANOMALY`, `MULE_FLOW_PRELIM`, `AUTH_ANOMALY_TRANSFER`, `MULTI_ACCOUNT_RING`.
- **Hard Legitimate Decoys (~5% of negatives):** `LEGIT_HIGH_VALUE`, `LEGIT_NEW_DEVICE`, `LEGIT_CORPORATE_PAYROLL`, `LEGIT_NEW_BENEFICIARY` — included specifically to test false-positive resilience rather than trivial linear separability.

---

## 3. Feature Engineering & Data Leakage Prevention

Implemented in `backend/app/fraud/features.py` (`FEATURE_SCHEMA_VERSION = "1.0.0"`, `32` numeric features across Transaction, Account, Beneficiary, Authentication, Device, Approval/Employee, SIEM, and preliminary Phase 5 Fan-In domains).

- **Strict Point-in-Time Guard:** Every database lookup constrains historical queries strictly to `< cutoff_timestamp` (`txn.created_at`).
- **Forbidden Leakage Guard:** `FORBIDDEN_LEAKAGE_COLUMNS` explicitly blocks `synthetic_label`, `is_fraud`, `scenario_name`, `analyst_classification`, `executed_at`, `future_balance_paise`, `post_txn_alert_count`, `approved_for_retraining`, and `txn_status_final` via runtime `FeatureLeakageError`.
- **Training-Only Preprocessing:** `SimpleImputer(strategy="median")` and `StandardScaler()` are fit **exclusively** on the chronological `70%` training partition.

---

## 4. Model Cards (Observed Evaluation on `DS-STANDARD-S20261226-7F0562`)

- **Dataset:** `100,000` rows (`70,000` train / `15,000` val / `15,000` test), `seed=20261226`, requested prevalence `2.0%`, actual prevalence `2.072%` (`2,072` positive rows), `total_wall_seconds=47.06 s`, `peak_memory_mb=154.52 MB`.
- **Run Code:** `RUN-B7503497` · **Threshold Selection Policy:** Selected on held-out `val` split minimizing FPR while maximizing Recall/F1 (target FPR $\le 5\%$).

### Held-Out Test Split Comparison (`15,000` transactions, `300` positives)

| Model | Calibration | Precision | Recall | F1 | PR-AUC | ROC-AUC | FPR | Brier | p95 Inf (ms) | Artifact (KB) |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| **Deterministic Rule Baseline** | N/A | 0.7929 | 0.8167 | 0.8046 | 0.7703 | 0.9837 | 0.0044 | N/A | — | — |
| **Isolation Forest** (`n=100`) | Unsupervised Sigmoid | 0.8105 | 0.8267 | 0.8185 | 0.8750 | 0.9895 | 0.0039 | N/A | 32.15 | 310.32 |
| **Logistic Regression** | 3-fold Sigmoid | 0.8855 | 0.9800 | 0.9304 | 0.9919 | 0.9998 | 0.0026 | 0.00136 | 6.22 | 3.47 |
| **XGBoost** (`max_depth=5, n=120`) | Native LogLoss | 0.9868 | 1.0000 | 0.9934 | 0.9967 | 0.9999 | 0.0003 | 0.00025 | 3.68 | 47.36 |
| **Random Forest** (`n=100, d=10`) *(Auto-Recommended)* | 3-fold Sigmoid | 0.9868 | 1.0000 | 0.9934 | **0.9983** | **1.0000** | 0.0003 | 0.00025 | 169.81 | 1,026.74 |

*Selection & Trade-off Note:* Validation-driven selection promoted `random_forest` (`v20261225.190953.3b44`) because it achieved the highest `val` PR-AUC (`1.0000` vs `0.9999`). However, `xgboost` achieved identical `test` Precision/Recall (`0.9868`/`1.0000`) with **46× lower single-row p95 inference latency (`3.68 ms` vs `169.81 ms`)** and **21× smaller artifact size (`47.36 KB` vs `1,026.74 KB`)**. Operators with `models:admin` can promote or roll back between any verified model version via `/api/v1/models/{id}/promote`.

### Channel & Value Slice Evaluation (`Random Forest` vs `XGBoost` on Test Split)

| Slice | Support (Pos) | Random Forest (Prec / Rec / F1 / PR-AUC) | XGBoost (Prec / Rec / F1 / PR-AUC) |
|---|---:|---|---|
| **UPI** | 6,719 (98) | 0.9608 / 1.0000 / 0.9800 / 0.9959 | 0.9608 / 1.0000 / 0.9800 / 0.9901 |
| **IMPS** | 2,966 (48) | 1.0000 / 1.0000 / 1.0000 / 1.0000 | 1.0000 / 1.0000 / 1.0000 / 1.0000 |
| **NEFT** | 2,152 (40) | 1.0000 / 1.0000 / 1.0000 / 1.0000 | 1.0000 / 1.0000 / 1.0000 / 1.0000 |
| **RTGS** | 656 (54) | 1.0000 / 1.0000 / 1.0000 / 1.0000 | 1.0000 / 1.0000 / 1.0000 / 1.0000 |
| **CORPORATE** | 795 (32) | 1.0000 / 1.0000 / 1.0000 / 1.0000 | 1.0000 / 1.0000 / 1.0000 / 1.0000 |
| **High-Value (`>= INR 50k`)** | 72 (33) | 0.9706 / 1.0000 / 0.9851 / 0.9942 | 0.9706 / 1.0000 / 0.9851 / 0.9896 |
| **Low-Value (`< INR 50k`)** | 14,928 (267) | 0.9889 / 1.0000 / 0.9944 / 0.9996 | 0.9889 / 1.0000 / 0.9944 / 0.9988 |

### Prevalence Sensitivity Check (`small`, `5,000` rows, `seed=20261227`, `0.5%` requested prevalence, 4 test positives)
- **Logistic Regression:** Precision `0.8000`, Recall `1.0000`, F1 `0.8889`, FPR `0.0008`, PR-AUC `1.0000`.
- **Random Forest / XGBoost:** Precision `1.0000`, Recall `0.7500` (`1 FN`, `0 FP`), F1 `0.8571`, FPR `0.0000`, PR-AUC `0.9500`.
- **Isolation Forest:** Precision `0.2500`, Recall `1.0000` (`12 FP`), F1 `0.4000`, PR-AUC `0.7929`.
- **Deterministic Baseline:** Precision `0.3077`, Recall `1.0000` (`9 FP`), F1 `0.4706`, PR-AUC `0.6667`.

---

## 5. End-to-End Real-Time Scoring Latency Benchmark (`bankshield_xdr.db`)

Measured across **15 stored synthetic transactions** with active model `random_forest vv20261225.190953.3b44`:

| Pipeline Stage | p50 (ms) | p95 (ms) | Target |
|---|---:|---:|---|
| Point-in-Time Feature Extraction (`extract_features_for_transaction`) | 12.67 | 30.06 | — |
| Model Inference (`predict_proba`) | 77.41 | 93.53 | — |
| Local SHAP Attribution (`shap.TreeExplainer`) | 5.86 | 9.63 | — |
| **Complete End-to-End Scoring + Persistence (`score_transaction_realtime`)** | **118.84** | **191.34** | **< 500 ms (Met)** |

---

## 6. Model Lifecycle, Drift Monitoring & Known Limitations

- **Artifact Integrity:** Artifacts are stored under `backend/data/model_registry/` with canonical path containment and mandatory SHA-256 checksum verification (`load_verified_artifact`). *Limitation:* Does not protect against an attacker with OS root/DBA write privileges modifying both DB hashes and files simultaneously.
- **MLflow Tracking:** Logged locally to `backend/data/mlruns/` via `mlflow-skinny==2.19.0` without requiring an external MLflow server.
- **Drift Methods (`app/fraud/drift.py`):** Population Stability Index (`PSI`), Jensen-Shannon Divergence (`JS`), and two-sample Kolmogorov-Smirnov (`KS`) tests emit `ModelDriftAlert` + `FRAUD_MODEL_DRIFT_DETECTED` SIEM events when thresholds trigger. *Limitations:* PSI is sensitive to bucket binning and sample size; KS p-values become hyper-sensitive on very large $N$ and ignore multivariate feature correlation shifts.
- **Split Coverage Honesty Note:** In the `standard` (`100,000` rows / `1,500` accounts) synthetic benchmark, uniform account assignment across chronological time meant nearly every account appeared in the training window, resulting in $<10$ rows in `unseen_accounts` and `<1` fraud row in `slice_new_acct` during test evaluation. Future generator improvements should reserve a dedicated cohort of holdout customer accounts strictly for post-split evaluation.
