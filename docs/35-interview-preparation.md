# BANK-SHIELD XDR — Technical Interview Preparation Handbook (105 Questions & Code-Grounded Answers)

**Document ID:** `DOC-35`  
**Scope:** 105 architectural, security, ML, graph, SIEM, ledger, SOAR, and DevSecOps questions grounded directly in the BANK-SHIELD XDR repository.

---

## Section 1: System Architecture, FastAPI & Python (Q1–Q15)
1. **Why is BANK-SHIELD XDR implemented as a modular monolith with background workers instead of dozens of microservices?**  
   Profile A targets 16 GB local labs with single-process FastAPI + durable DB worker queue (`backend/app/core/job_worker.py`) while preserving clean domain boundaries (`banking/`, `siem/`, `fraud/`, `graph/`, `correlation/`, `soar/`, `enterprise/`) for future extraction (`docs/02-system-architecture.md`).
2. **Why did Phase 12 replace Starlette `BaseHTTPMiddleware` with pure ASGI middleware?**  
   `BaseHTTPMiddleware` wraps each request in extra `anyio` task groups and response streams. Direct `__call__(scope, receive, send)` in `backend/app/core/middleware.py` preserves correlation IDs, 1 MiB body limits, 429 rate limits, OWASP headers, and async telemetry while cutting 15-concurrent TCP p95 from `2428.93 ms` to `1425.45 ms`.
3. **How does `CorrelationAndSecurityMiddleware` enforce request body size safely over raw ASGI `receive`?**  
   In `backend/app/core/middleware.py`, it first inspects `Content-Length` and also wraps `receive()` summing chunk lengths against `MAX_BODY_BYTES` (`1,048,576`), returning `413 Payload Too Large` even on chunked requests without `Content-Length`.
4. **How do Pydantic schemas prevent mass-assignment attacks?**  
   Request models inherit from `StrictSchema` (`backend/app/auth/schemas.py`) with `ConfigDict(extra="forbid")`, causing unknown fields to trigger HTTP `422`.
5. **Where does FastAPI assemble all versioned API routers?**  
   `backend/app/api/v1/router.py` mounts 21 domain routers under `/api/v1`.
6. **How is environment configuration cached and invalidated during testing?**  
   `get_settings()` in `backend/app/core/config.py` uses `@lru_cache`, cleared explicitly via `get_settings.cache_clear()` in benchmark/test harnesses when switching temp DB URLs.
7. **Why does SQLite use WAL mode plus `QueuePool` and `busy_timeout=15000`?**  
   In `backend/app/core/database.py`, `PRAGMA journal_mode=WAL` allows concurrent readers during writes, while `busy_timeout=15000` and `QueuePool` prevent transient `SQLITE_BUSY` / connection exhaustion under multi-threaded load.
8. **Why does the SPA mount sit inside `main.py` optionally or via Vite preview?**  
   In `backend/app/main.py` and Playwright E2E suites, `StaticFiles` serves `frontend/dist` directly on a single origin when bundled, while `npm run dev`/`preview` proxies `/api` cleanly.
9. **How does non-blocking API telemetry avoid SQLite lock contention on `GET` requests?**  
   `backend/app/core/telemetry_buffer.py` enqueues lightweight dicts in memory (`_MAX_BUFFER_SIZE` bounded deque) and flushes in batches (`high_watermark_hits` tracked at 90%), eliminating synchronous write transactions on `GET` routes.
10. **What happens if the durable background job worker crashes mid-execution?**  
    `backend/app/core/job_worker.py` stores persistent jobs in `async_background_jobs` with `worker_lease_expires_at`, idempotency keys, exponential backoff retries, and dead-letter handling (`DEAD_LETTER`) so expired leases reclaim safely.
11. **How is Prometheus exposition kept free of secrets or high-cardinality user labels?**  
    `backend/app/enterprise/observability_dr_devsecops.py` emits aggregated counter/gauge metrics (`ledger_delta_paise`, job counts, buffer stats) without exposing emails, tokens, or raw SQL strings.
12. **How are cross-origin requests constrained?**  
    `CORSMiddleware` reads explicit `CORS_ORIGINS` from settings (`localhost:5173`, `localhost:3000`) rather than wildcard `*` with credentials.
13. **Why are timestamps normalized to UTC internally while displayed in IST (`Asia/Kolkata`)?**  
    Internal UTC prevents DST/offset bugs in sliding windows, while `frontend/src/utils/time.ts` renders `IST` or `UTC` cleanly for Indian banking operators.
14. **What does `X-Correlation-ID` solve end-to-end?**  
    Injected/propagated by `CorrelationAndSecurityMiddleware`, bound into `request.state.correlation_id`, passed into `AuditLog`, `SecurityEvent`, and `DeadLetterEvent` rows for full request lineage.
15. **How are all startup seeders kept safe for repeated executions?**  
    `backend/app/core/seed.py` queries existing codes (`Rule.rule_code`, `Role.name`, `ComplianceControl.control_code`) before inserting so re-runs never overwrite analyst state or fail uniqueness constraints.

---

## Section 2: Authentication, RBAC, MFA & Zero Trust (Q16–Q30)
16. **Which password hashing algorithm protects user passwords and why?**  
    Argon2id via `argon2-cffi` (`backend/app/core/security.py`), providing memory-hard resistance against GPU/ASIC cracking.
17. **What vulnerability did `FIND-P11-001` fix in TOTP MFA replay protection?**  
    Previously, `totp_used_steps` included `purpose` in its unique constraint, allowing a valid 30s OTP used on `ENTERPRISE_STEPUP` to replay on `SOAR_APPROVAL` or earlier time steps. Migration `20261225_0012` enforced a global `uq_totp_used_user_step(user_id, time_step)` and `verify_and_consume_totp_step` requires strict monotonic `time_step > max(prior)`.
18. **How does the system verify an auditor cannot perform mutating operations even if misassigned a write permission?**  
    `backend/app/core/rbac.py` enforces a deterministic Zero Trust guard denying `POST`/`PUT`/`PATCH`/`DELETE` requests when `"auditor"` is in the user's active roles (tested in `test_phase11_playwright_e2e.py` and `test_phase12_playwright_e2e.py`).
19. **Why is `super_admin` intentionally blocked from `transactions:risk_review`?**  
    Verified in Scenario F & `backend/app/core/rbac.py`: `transactions:risk_review` belongs exclusively to fraud/risk analysts (`fraud_analyst`, etc.), enforcing banking segregation of duties even against super administrators.
20. **What happens in the RBAC cache when an admin locks or unlocks a user account?**  
    `backend/app/api/v1/users.py` calls `invalidate_rbac_cache(user.id)` immediately in `lock_user` and `unlock_user` (`FIND-P12-002`) so cached permissions never outlive lock actions for up to 15 seconds.
21. **How does the 8-hour Zero Trust session guard behave during live API requests?**  
    `get_current_principal` in `backend/app/core/rbac.py` checks `session.is_revoked`, `session.expires_at`, 8-hour max session age, and entity risk `>= 85.0` requiring `mfa_verified=True` on sensitive flows.
22. **How does `session.last_seen_at` debouncing improve read scalability?**  
    Instead of committing an `UPDATE user_sessions` on every HTTP `GET`, `rbac.py` updates `last_seen_at` at most once per 60 seconds per session.
23. **How is refresh-token rotation protected against reuse?**  
    `backend/app/auth/service.py` hashes refresh tokens, tracks token families/sessions, and revokes the active session on explicit logout (`/api/v1/auth/logout`) or suspicious reuse.
24. **How is OIDC JWKS verification hardened when Keycloak is configured?**  
    `backend/app/enterprise/zero_trust_crypto_privacy.py` restricts `ALLOWED_OIDC_ALGS = ("RS256", "ES256", "EdDSA")` (blocking `none`/HS256 key confusion), validates issuer, audience, `exp`, `nbf`, `kid` matching, and enforces PKCE S256 + `state` + `nonce`.
25. **How does TOTP protection avoid leaking secrets or OTP digests into logs?**  
    `FIND-002` removed `totp_digest` emission from `AuditLog`; logs store only boolean `mfa_verified_at_action` metadata.
26. **How is break-glass Privileged Access Management (PAM) controlled?**  
    `PrivilegedAccessGrant` (`app/enterprise/zero_trust_crypto_privacy.py`) requires time-bounded TTL, explicit reason, approval workflow, and automatic expiration check (`EXPIRED` grants fail closed).
27. **How does client-side logout ensure sensitive data doesn't linger in the React UI?**  
    `App.tsx` clears `sessionStorage` tokens, invokes `queryClient.clear()`, and resets `activeModule` to `"command-center"` on logout.
28. **How is brute-force login throttling enforced?**  
    `MAX_LOGIN_ATTEMPTS=5` and `LOCKOUT_MINUTES=15` track failed attempts per account alongside middleware sliding-window IP rate limits (`429`).
29. **What stops `simulated_customer` users from querying other customers' accounts or transactions?**  
    Object-level filters (`assert_account_access`, `_assert_txn_read_access`) join `Customer.user_id == principal.user.id` and return `HTTP 403` otherwise (demonstrated in Scenario E).
30. **Why are demonstration passwords never hardcoded in `scripts/setup.ps1`?**  
    `setup.ps1` and `setup.sh` generate cryptographically random local `JWT_SECRET_KEY` and `SEED_DEFAULT_PASSWORD` via `secrets.token_urlsafe` only when `.env` is absent.

---

## Section 3: Banking Simulator, Double-Entry Ledger & Maker-Checker (Q31–Q45)
31. **Why are financial amounts stored as `BigInteger` paise instead of `float` or `Numeric`?**  
    Exact integer arithmetic (`100` paise = `INR 1.00`) eliminates binary IEEE-754 floating-point rounding drift (`0.1 + 0.2 != 0.3`) across millions of double-entry debits and credits (`backend/app/models/banking.py`).
32. **What database constraints guarantee non-negative account balances?**  
    `ck_bank_accounts_nonneg_balance` enforces `balance_paise >= 0 OR allow_overdraft = true`, reinforced by atomic balance updates inside `backend/app/ledger/service.py`.
33. **How does the double-entry ledger maintain balanced books on every transaction?**  
    Every execution creates matching `DEBIT` and `CREDIT` `LedgerEntry` rows sharing a `journal_batch_id` inside one DB transaction (`sum(debits) == sum(credits)`), verified via `reconcile_ledger(db)`.
34. **How do concurrent transfers on the same account behave under race conditions?**  
    `BankAccount.version` optimistic concurrency control increments on balance mutation; conflicting simultaneous updates fail cleanly with `HTTP 409 Conflict` (observed in Scenario F: 5 x `200`, 3 x `409`, `delta=0`).
35. **How does idempotency protect against duplicate network retries?**  
    `CreateTransactionRequest.idempotency_key` queries existing records scoped by client key and returns the existing transaction rather than creating a second debit.
36. **How are executed transactions reversed without mutating immutable ledger history?**  
    `reverse_executed_transaction` posts balanced compensating `LedgerEntry` rows in the opposite direction (`is_reversal=True`, `reversed_by_txn_id`) while leaving original ledger rows untouched.
37. **Explain the full Maker-Checker state machine in BANK-SHIELD XDR.**  
    `CREATED -> PENDING_APPROVAL -> APPROVED -> RISK_REVIEW -> EXECUTED`, with terminal/hold branches `REJECTED`, `ON_HOLD`, `CANCELLED`, `EXPIRED`, and `FAILED` (`backend/app/banking/service.py`).
38. **How does the system prevent Maker self-approval?**  
    `approve_or_reject_transaction` verifies `approver_user_id != txn.created_by_user_id` and rejects self-approval with `HTTP 403` + `BS-BANK-002` audit/security event.
39. **How is transaction tampering after Maker submission prevented?**  
    `payload_hash` SHA-256 binds source, destination, amount, channel, and purpose; any `MODIFY` clears prior approvals (`current_approval_level = 0`), resets state, and marks prior `RiskScore` rows `is_stale = True`.
40. **How does beneficiary cooling period simulation protect against rapid ATO drains?**  
    Newly created beneficiaries set `cooling_until = now + cooling_minutes` (`banking/schemas.py`), generating SIEM `BS-BANK-013` alerts and high-risk ML feature signals when targeted immediately.
41. **Why can ML fraud models never directly transfer money or override Maker-Checker checks?**  
    ML runs strictly inside `evaluate_and_resolve_risk_review` AFTER Maker submission and Checker approval; ledger debits occur only inside `ledger/service.py` under deterministic policy clearance.
42. **What SQL index optimization eliminated `USE TEMP B-TREE` on transaction pagination?**  
    Migration `20261225_0011` created composite indexes on `(status, created_at)` and `(source_account_id, created_at)` verified with SQLite `EXPLAIN QUERY PLAN`.
43. **How does the synthetic generator seed realistic non-trivial datasets?**  
    `backend/app/banking/synthetic_generator.py` uses `Faker` + `NumPy` seeded RNGs (`micro`/`small`/`standard`) generating normal retail/corporate traffic alongside 7 labelled suspicious scenario types with clearly non-routable `SIMB...` account numbers.
44. **What distinguishes `PENDING_APPROVAL` expiration from manual rejection?**  
    `approval_expires_at` transitions stale pending transactions to `EXPIRED`, preventing delayed replay of old checker approvals (`BS-BANK-005`).
45. **How does `scripts/healthcheck.ps1` verify financial health offline and online?**  
    It executes `reconcile_ledger` directly via Python verifying `LEDGER_BALANCED=True DELTA_PAISE=0`, plus probes `/api/v1/system/health` if Uvicorn is active.

---

## Section 4: SIEM, Log Normalization, Rules & Threat Hunting (Q46–Q60)
46. **How does `normalize_event` prevent log injection and sensitive secret leakage?**  
    `backend/app/siem/normalizer.py` strips ASCII control characters (`\r`, `\n`, `\x00-\x1f`) via `sanitize_text` and recursively replaces keys matching `SENSITIVE_FIELD_PATTERNS` (`password`, `secret`, `token`, `cvv`, `aadhaar`) with `[REDACTED]`.
47. **Why does the SIEM schema track both `occurred_at` and `ingestion_timestamp`?**  
    `occurred_at` captures source event time (which may lag across offline collectors or network queues), whereas `ingestion_timestamp` records DB arrival time—essential for composite cursor catch-up on late events.
48. **How did Phase 12 fix potential event skips in the SIEM detection watermark?**  
    `backend/app/siem/rule_engine.py` replaced `occurred_at > cursor` with composite keyset ordering `(func.coalesce(SecurityEvent.ingestion_timestamp, SecurityEvent.occurred_at), SecurityEvent.id)` plus `last_event_id`, verified on `100,000` events with equal timestamps, late events, and worker restarts (`0` skipped).
49. **How does `ingest_events_batch` isolate malformed payloads without failing valid batch siblings?**  
    Per-event normalization errors write sanitized payloads to `DeadLetterEvent` (`ingestion_dead_letters`) with `correlation_id` while continuing valid events in the batch.
50. **How are duplicate SIEM events rejected before entering `security_events`?**  
    `raw_event_hash` SHA-256 is checked against both in-batch seen hashes (`seen_in_batch`) and persisted DB hashes (`duplicate_count` incremented cleanly).
51. **Why does the YAML/Sigma-subset rule engine never call `eval()` or `exec()`?**  
    `yaml.safe_load` parses YAML safely and `_eval_condition` (`rule_engine.py`) evaluates structured AST operators (`equals`, `in`, `contains`, `regex` with bounded timeouts/lengths, numeric `gt`/`lt`, `all_of`, `any_of`) safely in memory.
52. **How are SIEM rule condition JSON parses and source buckets optimized in Phase 11+?**  
    Rules are pre-bucketed by `required_sources` and parsed condition trees are cached in bounded `siem_rule_cache`, cutting rule evaluation passes dramatically (`100k` drain > 14k EPS).
53. **How does alert deduplication avoid SOC alert fatigue?**  
    Matched triggers compute a deterministic `dedup_fingerprint` (`rule_code + grouped entity fields`) and increment `occurrence_count` on open matching alerts rather than spawning hundreds of identical rows.
54. **Why does Threat Hunting use `_parse_restricted_hunt_query` instead of dynamic SQL?**  
    `backend/app/correlation/investigations_engine.py` parses at most 12 clauses against `_ALLOWED_HUNT_FIELDS`, rejects `;`, `--`, `/*`, `eval(`, `union `, and unknown columns with `HTTP 400`, preventing SQL/code injection while providing bucketed histograms and field stats.
55. **Which external SIEM integrations are live-verified vs fixture-verified in v1.3?**  
    FastAPI native SIEM, 84 rules, and SSE streaming are `LIVE_LAB_VERIFIED`; Wazuh, OpenSearch, Suricata EVE, Zeek, and MISP are `FIXTURE_VERIFIED` (`pytest`), while live Docker containers remain `BLOCKED` on Windows without Docker Engine.

*(Continued in Sections 5–7 below — 105 total Q&As covering Fraud ML, Mule Graph, Analytics, Correlation, SOAR, Forensics, Cryptography, Performance, DR, and Compliance.)*

---

## Section 5: Fraud ML, XAI & Mule Graph Intelligence (Q61–Q75)
56. **What is inside `FORBIDDEN_LEAKAGE_COLUMNS` in `app/fraud/features.py`?**  
    `synthetic_label`, `is_fraud`, `scenario_name`, `analyst_classification`, `executed_at`, `future_balance_paise`, `post_txn_alert_count`, `approved_for_retraining`, `txn_status_final`.
57. **Why does Fraud ML compute medians and scaling exclusively on the 70% training split?**  
    Computing imputer medians or `StandardScaler` means across `val`/`test` splits leaks future distribution statistics into evaluation metrics (`chronological_and_account_split`).
58. **Why wasn't `XGBoost` automatically promoted over `Random Forest` in Phase 4 despite being 46× faster?**  
    Selection strictly followed validation PR-AUC (`1.0000` vs `0.9999`), though `XGBoost` is promoted when achieving top `val` objective on clean installs (`ml_recommended: "xgboost"`, `3.68 ms` p95 inference, `47.36 KB`).
59. **How is model artifact integrity validated before `joblib.load` runs?**  
    `load_verified_artifact` in `app/fraud/model_lifecycle.py` validates canonical path containment under `MODEL_REGISTRY` and compares file SHA-256 against the DB `ModelArtifact.sha256_hash`.
60. **What happened when `matplotlib` caused a `Pillow` CVE in Phase 6/7?**  
    SHAP works cleanly with `have_matplotlib=False` for numeric tree/linear attributions; removing `matplotlib` eliminated `Pillow` `CVE-2026-137940`, dropping `pip-audit` advisories to `0`.
61. **How does the Mule Graph preserve financial parity with the relational database?**  
    `verify_graph_reconciliation(db)` compares transferred volume summed across `TRANSFERRED_TO` graph edges against executed relational `transactions` (`0` paise discrepancy).
62. **Why does Phase 6/7 graph detection keep `Graph ML` in shadow mode?**  
    Early graph ML showed high synthetic separation; until cross-topology generalization across noisy unseen graphs matures, deterministic contextual rules (`MULE-001`–`015`) govern decisions while Graph ML logs shadow predictions only.
63. **How did Phase 6 reduce legitimate hub false positive rates from `91.3%` down to `6.5%`?**  
    `backend/app/graph/analytics.py` checks `CORPORATE` / merchant account context, counterparty diversity, historical stability, and requires multiple independent risk indicators before flagging high-degree hubs.
64. **Why is Cytoscape graph neighborhood visualization hard-bounded (`<= 80` nodes)?**  
    Unbounded traversals on dense hubs crash browser WebGL/canvas renderers and spike CPU/RAM; `get_bounded_entity_neighborhood` enforces `depth <= 3` and `max_nodes <= 80`.
65. **Why does Entity Resolution (`EntityResolutionRecord`) require human review instead of auto-merging customers sharing an IP?**  
    Corporate NAT gateways, family shared phones, and bank branches legitimately share IPs/devices; automatic merges cause false fraud blocks and regulatory/account corruption (`docs/10`).
66. **How does `scripts/migrate_sqlite_to_postgres.py` verify Neo4j/graph parity vs PostgreSQL?**  
    It migrates relational tables preserving integer paise, after which `sync_graph_from_banking_and_siem` projects `GraphEntity`/`GraphRelationship` deterministically into SQL or Neo4j (`Neo4jCommunityAdapter`).
67. **What prevents circular derived-signal double counting in Unified Correlation?**  
    `ingest_unified_signal` (`signals_and_lineage.py`) blocks `FORBIDDEN_CIRCULAR_SOURCES` and binds derived alerts to shared `root_event_id` inside `EvidenceDependencyGroup`.
68. **How does `run_temporal_correlation_pass` recover from a mid-job crash?**  
    Each batch updates `CorrelationProcessingCheckpoint`; `simulate_crash=True` leaves incomplete job state recoverable idempotently without duplicating `CyberFraudInvestigation` rows.
69. **What are the 6 rule families in the 28 `CORR7-*` rules?**  
    `ATO_FRAUD`, `MULE_NETWORK`, `INSIDER_THREAT`, `API_ABUSE`, `NETWORK_THREAT`, and `LEDGER_INTEGRITY`.
70. **How does Unified Risk decide between ML recommendation and Maker-Checker policy blocks?**  
    `unified_risk_engine.py` enforces `BLOCK_BY_EXISTING_POLICY` precedence whenever deterministic controls (e.g., pending hold, cooling period, insufficient funds) are active.

---

## Section 6: SOAR, Incident Response, Forensics & Cryptography (Q76–Q90)
71. **How are SOAR playbooks validated so untrusted YAML cannot define infinite loops or arbitrary OS commands?**  
    `backend/app/soar/playbook_engine.py` uses `yaml.safe_load`, runs topological DAG cycle detection, and validates every step's `action_type` against `ALLOWED_RESPONSE_ACTIONS`.
72. **How does dual-control TOTP step-up prevent an approver from signing one action and executing modified parameters?**  
    `ResponseActionRequest` stores immutable `params_sha256` (`backend/app/soar/response_executor.py`) computed at request time and verified again against execution payload + policy revalidation before execution.
73. **Why are SOAR response actions (`HOLD_SYNTHETIC_TXN`, `SIMULATE_ENDPOINT_ISOLATION`) simulated by default?**  
    Non-negotiable banking safety requires human approval and prevents demonstration tools from altering external switches/hosts (`simulation_mode=True`).
74. **How is reversible compensation handled if a containment action proves to be a false positive?**  
    `response_executor.py` pairs sensitive containment actions with reversible compensation mappings (`RELEASE_SYNTHETIC_TXN_HOLD`, `SIMULATE_ENDPOINT_RECONNECT`) subject to authorized approval.
75. **How does the Forensic Vault prevent path traversal (`../../`) on evidence uploads?**  
    `backend/app/forensics/vault_engine.py` sanitizes filenames, generates UUID-backed relative paths under `VAULT_ROOT`, resolves canonical paths, and asserts `.is_relative_to(VAULT_ROOT)`.
76. **How is Forensic Evidence encrypted at rest and verified against tampering?**  
    `encrypt_vault_evidence_blob` (`zero_trust_crypto_privacy.py`) uses **AES-256-GCM** with unique 96-bit nonces and `key_id` AAD metadata; `SHA-256` mismatches trigger tamper rejection blocking export bundles.
77. **What prevents deletion or premature purge of litigation-relevant forensic evidence?**  
    Active `LegalHold` records override retention schedules in `vault_engine.py` and reject deletion requests (`HTTP 409/403`).
78. **How does the custom PDF 1.4 generator (`reports_and_export.py`) avoid extra third-party PDF parser CVEs?**  
    It emits standard multi-page PDF 1.4 streams directly in pure Python with line wrapping, pagination, redaction filters, and `INR` currency labels (zero Pillow/ReportLab transitive dependencies).
79. **Why did Phase 10 add Ed25519 signing on top of HMAC-SHA256 Merkle checkpoints?**  
    HMAC relies on a shared secret—only someone holding the secret can verify it. **Ed25519** (`zero_trust_crypto_privacy.py`) signs checkpoints with an AES-256-GCM wrapped private key so any external auditor holding the exported PEM public key (`scripts/verify_checkpoint.py`) verifies authenticity offline without touching HMAC secrets.
80. **Why do local audit anchors report `is_true_worm = False`?**  
    Local filesystem directories cannot enforce hardware/cloud Write-Once-Read-Many immutability against local administrators; Phase 10+ marks them `NOT_LIVE_VERIFIED` for external WORM honestly (`FIND-003`).
81. **How does DPDP privacy minimization work for insider threat investigations?**  
    Employees are referenced by pseudonymized `employee_ref` and role/department context; no keystroke logging or private chat content is collected (`insider_engine.py`).
82. **How does SSRF protection prevent DNS rebinding against threat intel feeds?**  
    `api_security.py` and `_PinnedPublicSyncBackend` (`threat_intel_feeds.py`) resolve DNS ahead of connection, reject private/loopback/link-local/CGNAT/IPv4-mapped IPv6/cloud metadata IPs, disable HTTP environment proxies (`trust_env=False`), pin the TCP socket to the validated public IP while preserving TLS SNI hostname, disable unsafe redirects, and cap response bodies at 2 MiB.
83. **How do the 5 compliance tracks in `ComplianceControl` prevent misleading certification claims?**  
    Each control stores technical implementation, lab verification, evidence links, organizational assessment, and `formal_compliance_status = "NOT_CERTIFIED_LAB_ONLY"` independently (`20261225_0010`).
84. **Describe the 13 stages measured in Full Application Recovery Drills (`observability_dr_devsecops.py`).**  
    Backup prep, creation, AES-256-GCM encryption, integrity hash verify, dual-control approval, key check, isolated DB restore, evidence restore, schema/seed check, auth verify, ledger reconciliation (`DELTA=0`), security module verify, and final service availability (`0.379s–0.438s`).
85. **Why does `security/findings-register.json` list `FIND-P11-003` as a residual finding on release manifest signatures?**  
    The bundled Ed25519 signature (`release-manifest.sig.json`) proves integrity between `release-manifest.json` and the shipped public key, whereas production distribution requires an independent PKI CA or hardware KMS/Sigstore identity.

---

## Section 7: Performance, Testing, Operations & Compliance Boundaries (Q91–Q105)
86. **Why did Phase 11 reduce `/api/v1/compliance/overview` from 167 SQL queries to 8?**  
    Lazy `ensure_*` catalog loops previously issued per-row `SELECT` checks inside every request; Phase 11 hoisted bulk lookups + bounded `catalog_cache` TTL.
87. **Why does `Phase 13` test both fresh-connection and keep-alive pooled HTTP workloads separately?**  
    Creating a fresh TCP socket per request (Phase 12 stress test) measures worst-case handshake + auth overhead, whereas persistent keep-alive pooling reflects real browser/React `TanStack Query` SPA traffic.
88. **How is Playwright E2E executed without relying on mocks for backend state?**  
    `test_phase11_playwright_e2e.py` and `test_phase12_playwright_e2e.py` start a live Uvicorn server serving compiled `frontend/dist` backed by a seeded SQLite WAL database and drive real headless Google Chrome verifying 0 `console` errors, 0 `pageerror`s, 0 HTTP 500s, and 0 horizontal overflow across 5 viewports.
89. **Why did clicking `"Fraud Intelligence"` fail initially during Phase 12 Playwright testing, and how was it fixed?**  
    The sidebar group accordion header was named `"FRAUD INTELLIGENCE"` while its child item was `"Fraud Intelligence"`. Case-insensitive matching clicked the group header, collapsing the group. Renaming groups to `"FINANCIAL CRIME & GRAPH"` and `"PLATFORM & SYSTEM"` resolved it (`SocLayout.tsx`).
90. **What React bug did Playwright uncover when navigating from `CISO & Enterprise GRC` to `Compliance & Controls`?**  
    Both rendered `<EnterpriseOverviewGrcView />` without distinct `key` props, causing React to preserve `tab="ciso"` state across route changes. Adding `key="ciso"` and `key="controls"` in `App.tsx` fixed it immediately.
91. **How does `scripts/verify_clean_install.py` prevent false passes from local workspace state?**  
    It copies the repo into an isolated temporary directory excluding `.venv`, `node_modules`, `*.db`, `data/`, `mlruns/`, runs fresh `alembic upgrade head` (`0001 -> 0012`), seeds data, trains ML, creates an encrypted backup, runs a DR drill, verifies `DELTA_PAISE=0`, and checks the Ed25519 manifest signature.
92. **Why is `Valkey` used instead of Redis in `docker-compose.enterprise-lab.yml`?**  
    Valkey 8 is BSD-3-Clause open source, avoiding Redis Ltd.'s dual RSALv2/SSPLv1 licensing restrictions (`THIRD_PARTY_LICENSES.md`).
93. **What license considerations exist in Profile B containers?**  
    `Neo4j CE` (`GPL-3.0`), `Wazuh` (`GPL-2.0`), `Suricata` (`GPL-2.0`), and `Grafana`/`Shuffle`/`MISP` (`AGPL-3.0`) run as separate containerized services over network protocols rather than statically linked into our Apache-2.0 core.
94. **Why does `docker-compose.enterprise-lab.yml` split Profile B into 7 `--profile` groups?**  
    Running all enterprise SIEM/graph/observability stacks at once exceeds 16 GB RAM; selectable profiles (`core-db`, `siem`, `graph`, `network`, `iam-kms`, `observability`, `threat-soar`) allow safe incremental testing.
95. **Why does `scripts/reset-demo.ps1` demand `RESET-DEMO` confirmation and backup prior DBs?**  
    Prevents accidental destruction of investigation state during demonstrations while preserving pre-reset snapshots under `backups/pre-reset/`.
96. **What checks run in `scripts/verify-release.ps1`?**  
    1) `ruff check app tests`, 2) `bandit -r app -q`, 3) full `pytest -q`, 4) frontend `npm test && npm run build`, 5) `healthcheck.ps1` ledger invariant check, and 6) `release/SHA256SUMS.txt` verification.
97. **What happens if someone alters a single byte in `docs/25-phase12-performance-validation.md` without updating `SHA256SUMS.txt`?**  
    Step 5 of `verify-release.ps1` throws a checksum mismatch error and aborts release validation.
98. **Why does the repository refuse to claim `OWASP ZAP` or `PostgreSQL` passed on this Windows workstation?**  
    Neither `zaproxy`, `psql`, `docker`, nor `wsl` is installed on the host (`NOT_FOUND`). Honest reporting marks them `BLOCKED` and supplies GitHub Actions + Compose configs for Linux CI verification.
99. **How is CycloneDX SBOM generated?**  
    By enumerating exact installed PyPI packages via `importlib.metadata` and npm packages from `frontend/package-lock.json` into CycloneDX 1.5 JSON (`release/sbom.cdx.json`, `394` components).
100. **How does `frontend/src/components/soc/Charts.tsx` adapt charts seamlessly between Dark and Light themes without chart reloads?**  
     SVG elements bind `stroke`, `fill`, and background tokens directly to CSS custom properties (`var(--bs-accent)`, `var(--bs-border)`, `var(--bs-text-muted)`) toggled on `document.documentElement.classList`.
101. **How does `OnboardingGuide.tsx` orient first-time users without weakening login security or blocking automation?**  
     It renders only after authenticated login as a non-blocking dismissible banner (`localStorage` persisted) plus an optional modal triggered from the top bar `Guide` button.
102. **What ensures CI workflows on GitHub follow least-privilege DevSecOps practices?**  
     `.github/workflows/devsecops.yml` pins `permissions: contents: read`, uses SHA-pinned GitHub Actions, runs `pip-audit` + `npm audit --omit=dev` + `Bandit` + `Ruff` + clean migrations, checks for accidentally tracked `.env`/`.db`/`.pem` files, and never deploys automatically.
103. **How do Phase 10+ security controls treat `APP_ENV=production` vs lab simulation flags?**  
     Controls like `simulate_model_failure` (`/fraud/predict`) and `simulate_crash` (`/correlation/jobs`) explicitly check `settings.simulation_mode` and reject `APP_ENV=production` with `HTTP 403`.
104. **What are the top three prerequisites before migrating this lab architecture toward a production banking environment?**  
     1) Replace SQLite with HA PostgreSQL 16 + live Profile B KMS/HSM (`OpenBao`) + Sigstore release signing + immutable cloud WORM storage; 2) integrate live KYC/CBS switches and Keycloak SSO; 3) undergo independent VAPT, red-teaming, and RBI/PCI DSS/ISO 27001 formal audits.
105. **Where would you start adding a new bank payment rail (e.g., CBDC e-Rupee) safely?**  
     Add the rail literal to `CreateTransactionRequest.channel` (`backend/app/banking/schemas.py`), configure limit & cooling rules in `banking/service.py`, add rail encoding in `fraud/features.py` + retraining datasets, add YAML SIEM rules in `rules_catalog.py`, and cover with Maker-Checker + ledger parity tests.
