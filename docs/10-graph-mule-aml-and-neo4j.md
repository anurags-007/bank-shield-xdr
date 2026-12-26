# BANK-SHIELD XDR — Phase 5: Graph Mule Intelligence, AML Investigation & Neo4j Integration

> [!IMPORTANT]
> **Synthetic & Non-Regulatory Notice:** All graph projections, community metrics, entity links, experimental Graph ML scores, and simulated AML/SAR reports operate exclusively on synthetic laboratory data. Reports carry the mandatory watermark `SIMULATION ONLY — NOT FOR REGULATORY SUBMISSION`.

---

## 1. Phase 4 Generalization & Security Remediation Gate

Before implementing Phase 5 graph capabilities, the following Phase 4 limitations were addressed and re-verified on `DS-STANDARD` (`100,000` transactions, `seed=20261226`, `RUN-A937CD99`, `peak_memory_mb=157.44 MB`):

1. **Dedicated Unseen Customer & Cold-Start Cohort (`app/fraud/dataset_engine.py`):**
   - Reserved the final `15%` of accounts strictly for the chronological test window with cold-start ages (`0.5–45.0` days) and overlapping legitimate decoy traffic (`8%` of negatives).
   - **Held-Out Unseen Accounts (`9,833` rows, `199` positives):**
     - `logistic_regression`: Precision `0.9037`, Recall `0.9899`, F1 `0.9448`, FPR `0.0022`, PR-AUC `0.9954`, Brier `0.00103`.
     - `random_forest`: Precision `0.9950`, Recall `1.0000`, F1 `0.9975`, FPR `0.0001`, PR-AUC `1.0000`, Brier `0.00011`.
     - `xgboost` *(Platt Sigmoid 20% calibration slice)*: Precision `1.0000`, Recall `0.9950`, F1 `0.9975`, FPR `0.0000`, PR-AUC `1.0000`, Brier `0.00013`.
     - `isolation_forest`: Precision `0.7240`, Recall `0.8040`, F1 `0.7619`, FPR `0.0063`, PR-AUC `0.8587`.
   - **New-Account Cold-Start Slice (`880` rows, `18` positives, age `< 60` days):**
     - `random_forest` & `xgboost`: Precision `1.0000`, Recall `1.0000`, F1 `1.0000`.
     - `logistic_regression`: Precision `0.9000`, Recall `1.0000`, F1 `0.9474`.
     - `isolation_forest`: Precision `0.6087`, Recall `0.7778`, F1 `0.6829`.
2. **Model Selection & XGBoost Calibration Review (`app/fraud/model_lifecycle.py`):**
   - Added held-out chronological `20%` Platt sigmoid calibration for `XGBClassifier` (`platt_coef`, `platt_intercept`, reducing test Brier to `0.00020` and inference p95 to `3.67 ms` with `47.82 KB` artifact vs `random_forest` `175.76 ms` and `1,070.87 KB`).
   - Retained the currently approved `random_forest` active model pending explicit governance sign-off (`auto_promote_if_none_active=False`).
3. **Security Remediation (`app/api/v1/fraud_api.py` & dependency audit):**
   - Restricted `simulate_model_failure=True` strictly to `simulation_mode=True` (non-production) AND `models:admin` RBAC permission (`403 Forbidden` verified for ordinary `fraud_analyst` and `banking_maker`).
   - Verified `npm audit --omit=dev` (`0` production vulnerabilities; `8` dev-only advisories in `vitest`/`jsdom`/`esbuild`) and `pip check` (`No broken requirements found`).

---

## 2. Graph Architecture, Schema & Ingestion

```text
Authoritative Relational DB (Customers, Accounts, Devices, Beneficiaries, Transactions, SIEM Alerts)
       |
       v  [Idempotent Sync + Checkpoints + Ledger Parity Guard]
Typed Graph Entities (9 Types) & Relationships (12 Types)  [schema_version="1.0.0"]
       |
       +--------------------------------------+
       |                                      |
       v                                      v
Profile A: NetworkX Engine             Profile B: Neo4j CE Adapter (Optional)
(Bounded DiGraph + Entity Graph)       (Parameterized Cypher, Unconfigured locally)
       |
       v
15 Mule Detection Categories (MULE-001 .. MULE-015) + Louvain Communities + PageRank/Betweenness
       |
       v
Shadow-Mode Graph Risk Engine (0-100) + AML Cases + Simulated Reports + Cytoscape.js UI
```

- **Typed Entities (`graph_entities`):** `ACCOUNT`, `CUSTOMER`, `DEVICE`, `IP_ADDRESS`, `BENEFICIARY`, `EMPLOYEE`, `TRANSACTION`, `SECURITY_ALERT`, `IDENTIFIER` (SHA-256 pseudonymous references; no raw phone/PAN exposed).
- **Typed Relationships (`graph_relationships`):** `CUSTOMER_OWNS_ACCOUNT`, `TRANSFERRED_TO`, `INITIATED_TRANSACTION`, `RECEIVED_TRANSACTION`, `USED_DEVICE`, `ACCESSED_FROM`, `REGISTERED_BENEFICIARY`, `SHARES_IDENTIFIER`, `CREATED_TRANSACTION`, `APPROVED_TRANSACTION`, `ASSOCIATED_WITH_ALERT`, `LINKED_TO_INVESTIGATION`.
- **Idempotency & Reconciliation:** Repeated `POST /api/v1/graph/sync` deduplicates transaction references via `evidence_refs_json` and preserves exact ledger parity (`verify_graph_reconciliation`: `5,065` executed transactions = `29,012,577,100` paise, `0` delta).
- **Temporal Snapshots:** `POST /api/v1/graph/snapshots` projects strictly `first_seen_at <= cutoff_timestamp`, preventing future transactions from leaking into historical graph evaluations.

---

## 3. Entity Resolution & 15 Mule Detection Rules

- **Non-Auto-Merging Entity Resolution (`entity_resolution_records`):** Links `SHARED_IDENTIFIER`, `SHARED_IP`, `SHARED_BENEFICIARY`, and shared devices with confidence scores and explicit `legitimate_context` caveats (e.g., family households, corporate NAT, utility vendors). Analysts decide `CONFIRMED` or `REJECTED_LEGITIMATE` without corrupting customer ownership.
- **15 Detection Categories (`app/graph/analytics.py`):** `MULE-001` Abnormal Fan-In, `MULE-002` Abnormal Fan-Out, `MULE-003` Rapid Pass-Through, `MULE-004` Circular Fund Flow, `MULE-005` Multi-Hop Layering, `MULE-006` Shared Device Cluster, `MULE-007` Shared Identifier Cluster, `MULE-008` Beneficiary Concentration, `MULE-009` Dormant Network Activation, `MULE-010` New Account Cluster, `MULE-011` Financial Intermediary Bridge, `MULE-012` Suspicious Community, `MULE-013` ATO-Connected Network, `MULE-014` Employee-Handled Network Cluster, `MULE-015` Multi-Alert Account.

---

## 4. Measured Performance & Experimental Graph ML Evaluation

### Live Database Graph Benchmarks (`bankshield_xdr.db`)
- **Full Rebuild (`sync_graph_from_banking_and_siem`):** `7,115` entities, `17,091` relationships (`5,150` transactions, `231` alerts) in `17,374.1 ms`.
- **15-Rule + Louvain + Centrality Job (`GJOB-58EE0DCB`):** `6` communities (`1` suspicious), `496` detections in `5,083.81 ms`, `56.29 MB` peak memory.
- **Bounded 2-Hop Neighborhood Query (`depth=2, max_nodes=80`, 20 accounts):** p50 `24.63 ms`, **p95 `31.09 ms`** (target `< 500 ms` met).
- **Incremental Account Graph Risk Scoring (20 accounts):** p50 `14.79 ms`, **p95 `19.35 ms`** (target `< 1,000 ms` met).

### 10,000-Account / 100,000-Transaction Synthetic Network (`profile="standard"`, `seed=20261226`)
- `10,000` accounts (`844` synthetic mules, `1,451` hard legitimate hubs, `1,943` unseen holdout accounts), `84,849` directed edges:
- Generation + partition-isolated feature extraction: `34,559.74 ms`
- PageRank (`max_iter=200`): `300.73 ms` · Louvain Communities: `11,327.83 ms` · SCC: `273.83 ms`
- Peak `tracemalloc` memory: **`167.51 MB`**

### Experimental Community-Isolated Graph ML (`profile="small"`, `1,500` accts / `10,000` txns)
- `deterministic_graph_rules`: Precision `0.1667`, Recall `1.0000`, FPR `0.5745`, **Legitimate Hub FPR `0.8000`** (demonstrating high false positives on naive rules without legitimate-hub discrimination).
- `graph_only_isolation_forest`: Precision `0.9048`, Recall `0.7037`, F1 `0.7917`, PR-AUC `0.7970`, Legitimate Hub FPR `0.0400`.
- `txn_only_random_forest`, `graph_only_logistic_regression`, `graph_only_random_forest`, `combined_txn_graph_random_forest`, `combined_txn_graph_xgboost`: all achieved `1.0000` F1/PR-AUC on `small` holdout communities — retained strictly **`EXPERIMENTAL_SYNTHETIC_ONLY`** (GNN omitted for Phase 5 CPU budget) until harder overlapping field telemetry is validated.

---

## 5. Optional Profile B Neo4j Community Edition Setup

1. Deploy Neo4j Community Edition (`neo4j:5-community`) in an isolated Docker network (Profile B) and set `NEO4J_URI`, `NEO4J_USERNAME`, and `NEO4J_PASSWORD` in `.env` (never in git).
2. Inspect connectivity via `GET /api/v1/graph/neo4j/health` and trigger parameterized `UNWIND` batch sync via `POST /api/v1/graph/neo4j/sync` (`graph:admin` required).
3. All Cypher labels/relationship types are allowlist-checked via `sanitize_cypher_identifier` and queries are strictly parameterized with `LIMIT <= 100`. Because Neo4j is not installed on the local Windows dev host, Profile B live connectivity remains **pending external Docker/Linux lab verification**, while Profile A (`NetworkX`) operates completely locally.
