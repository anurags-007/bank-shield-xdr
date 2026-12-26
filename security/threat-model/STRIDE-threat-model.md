# BANK-SHIELD XDR — STRIDE Threat Model

**Methodology:** STRIDE (Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, Elevation of Privilege)  
**Scope:** Phase 1 Foundation through Full Platform Architecture  

---

## 1. Critical Assets

| Asset ID | Asset | Impact if Compromised |
|---|---|---|
| A-01 | Double-entry banking ledger & account balances | Unauthorized balance manipulation, silent financial integrity failure |
| A-02 | Identity store, JWT signing keys, MFA secrets, sessions | Account takeover, privilege escalation, unauthorized approvals |
| A-03 | Maker-checker state machine & approval records | Bypass of dual control, fraudulent high-value transfer execution |
| A-04 | Audit logs & forensic evidence store | Destruction/alteration of attacker traces, compromised investigations |
| A-05 | ML fraud models, training data, risk weights | Evasion of fraud detection, poisoning attacks, false-negative spikes |
| A-06 | Event pipeline & correlation engine | Blind spots in SIEM/XDR, suppressed alerts, missed cyber-fraud chains |
| A-07 | SOAR playbook engine & response approvals | Unauthorized account freezes, endpoint isolation, or destructive actions |
| A-08 | Synthetic customer PII & employee monitoring logs | Privacy breach (even in synthetic/lab data, sets unsafe patterns) |

---

## 2. Trust Boundaries

1. **TB-1 (External/Browser -> Reverse Proxy / API Gateway):** Untrusted client requests entering FastAPI via HTTP/TLS.
2. **TB-2 (API Layer -> Domain Services & AuthZ):** Authenticated user context crossing into privileged banking, SOC, or admin operations.
3. **TB-3 (Application -> Transactional DB & Evidence Vault):** SQL boundary separating application code from persistent ledger and forensic records.
4. **TB-4 (Log/Telemetry Producers -> Ingestion & Correlation):** External/lab log sources (Wazuh, Suricata, Zeek, MISP, API logs) that may contain attacker-controlled strings (log injection / SSRF).
5. **TB-5 (ML Pipeline -> Risk Decision Engine):** Untrusted features or model artifacts influencing transaction holds.
6. **TB-6 (SOAR Engine -> Simulated Infrastructure Actions):** Playbook execution boundary requiring human approval for sensitive actions.

---

## 3. STRIDE Threat Register

| ID | Category | Threat Description | Target | Likelihood | Impact | Controls Implemented / Planned | Residual Risk |
|---|---|---|---|---|---|---|---|
| T-01 | **S**poofing | Stolen or forged JWT / session hijacking / brute-force login | A-02, TB-1 | High | Critical | Argon2id hashing, short-lived access tokens (15m), DB-backed refresh token rotation & reuse detection, TOTP MFA, rate limiting & account lockout | Low (token theft during active window mitigated by short TTL & session revocation) |
| T-02 | **T**ampering | Direct balance modification bypassing double-entry ledger | A-01, TB-3 | Medium | Critical | Append-only `ledger_entries`, DB `CHECK` constraints, balance reconciliation checks, no direct balance PATCH endpoints | Low (privileged DBA tampering remains out-of-band risk) |
| T-03 | **T**ampering | Maker-checker self-approval or replay of approval request | A-03, TB-2 | High | Critical | Server-side & DB `CHECK (maker_id <> checker_id)`, state machine transition validation, idempotency keys, immutable payload hash after submission | Low |
| T-04 | **R**epudiation | Insider or attacker deletes/alters audit logs to hide actions | A-04, TB-3 | Medium | High | SHA-256 hash-chained `audit_logs`, separate `forensics` access permissions, periodic integrity verification endpoint | Medium (hash chain detects tampering; a fully privileged OS/DB root attacker could rewrite the whole chain unless exported to WORM storage) |
| T-05 | **I**nformation Disclosure | IDOR/BOLA exposing another customer's accounts or employee monitoring data | A-08, TB-2 | High | High | Mandatory object-level ownership checks in every query, strict RBAC permissions, masked identifiers in UI/logs, zero secrets/tokens in telemetry | Low |
| T-06 | **I**nformation Disclosure | Secret leakage in `.env`, git history, or stack traces | A-02, TB-1 | Medium | High | `.env.example` placeholders only, `.gitignore` rules, `gitleaks` scanning, generic error envelopes in production mode | Low |
| T-07 | **D**enial of Service | API flooding, oversized payloads, or event pipeline exhaustion | A-06, TB-1 | High | Medium | Rate limiting middleware, request size limits, async worker queues with backpressure, fail-safe `RISK_REVIEW` when scoring is unavailable | Medium |
| T-08 | **E**levation of Privilege | Mass assignment (`is_superuser`, `role_id`) or CSRF/XSS against SOC analyst | A-02, TB-1/2 | High | Critical | Strict Pydantic input schemas (forbidding extra fields), `HttpOnly`/`SameSite` or Bearer header discipline, CSP & security headers, React auto-escaping | Low |
| T-09 | **T**ampering / **E**oP | Malicious log/TI payload triggering XSS or SSTI in SOC UI or MISP parser | A-06, TB-4 | Medium | High | Strict JSON schema validation, URL/HTML sanitization, no `eval`/`pickle` deserialization of untrusted payloads | Low |
| T-10 | **T**ampering | ML model poisoning or adversarial evasion lowering risk scores | A-05, TB-5 | Medium | High | Deterministic rule overrides cannot be suppressed by low ML score; model artifact SHA-256 verification; drift monitoring | Medium |
| T-11 | **E**levation of Privilege | Automated SOAR playbook freezing accounts without authorization | A-07, TB-6 | Medium | High | Simulation mode by default; `response_approvals` gate required before sensitive actions execute | Low |
| T-12 | **T**ampering (ML) | **Data & Label Poisoning** in synthetic or historical training datasets | A-05, TB-5 | Medium | High | Synthetic dataset SHA-256 fingerprinting (`DatasetVersion`), chronological splitting, drift alerts (PSI/JS/KS), strict separation of `synthetic_label` vs `analyst_feedback` | Medium (future Phase 5+ automated retraining pipelines require statistical outlier quarantine) |
| T-13 | **T**ampering (ML) | **Feedback Poisoning** via malicious/compromised analyst classifications | A-05, TB-2 | Medium | High | Dual-field governance (`approved_for_retraining` separate from raw review decision), RBAC `fraud:review`, immutable `analyst_feedback` audit trail | Medium |
| T-14 | **T**ampering (ML) | **Model Poisoning & Artifact Tampering / Unsafe Deserialization** (rogue `.joblib`/pickle RCE) | A-05, TB-5 | High | Critical | Canonical path containment under `MODEL_STORAGE_ROOT`, mandatory SHA-256 verification before `joblib.load()`, fail-safe fallback (`RISK_REVIEW` + `FRAUD_MODEL_UNAVAILABLE` SIEM alert) | Low (host root with write access to both DB hashes & filesystem remains out-of-band) |
| T-15 | **E**levation of Privilege | **Unauthorized Model Replacement or Rollback** pushing unreviewed weights to live scoring | A-05, TB-2 | Medium | Critical | Newly trained models default to `CANDIDATE`; promotion/rollback requires `models:admin` (`super_admin` or `soc_manager`) and writes `MODEL_PROMOTED` audit chain entries | Low |
| T-16 | **T**ampering (ML) | **Adversarial Input Manipulation & Evasion** crafting transactions to suppress ML score | A-05, TB-1/5 | High | High | Mandatory deterministic controls (maker-checker, insufficient funds, velocity limits, `FRD-001`..`FRD-008`) never overridden by low ML scores; hybrid risk policy clamps floor/overrides | Medium |
| T-17 | **T**ampering | **Fraud Risk Threshold & Weight Manipulation** weakening `CRITICAL`/`HIGH` cutoffs | A-05, TB-2 | Medium | High | Sum-to-1.0 server-side validation, `models:admin` RBAC restriction, immutable versioned `RiskPolicyVersion` history, `RISK_POLICY_UPDATED` audit events | Low |
| T-18 | **I**nformation Disclosure | **Model Theft / Extraction** via unconstrained `/fraud/predict` black-box querying | A-05, TB-1/2 | Medium | Medium | Authenticated `fraud:read` RBAC required, rate limiting, no direct raw model weight/artifact download APIs exposed | Low |
| T-19 | **T**ampering | **Feature Pipeline Compromise / Target Leakage** inflating training AUC or breaking inference | A-05, TB-5 | High | Critical | Strict `FORBIDDEN_LEAKAGE_COLUMNS` runtime assertions (`assert_no_leakage_columns`), immutable `FeatureSchemaVersion` registry, point-in-time `< cutoff` SQL bounds, immutable `FraudFeatureSnapshot` | Low |
| T-20 | **D**enial of Service | **Training Resource Exhaustion** via huge dataset profiles or unbounded job concurrency | A-05, TB-2 | Medium | Medium | RBAC `models:train` restriction, Pydantic profile/row bounds, bounded CPU threading (`n_jobs=2`), tracemalloc tracking, fail-safe scoring isolation | Low |
| T-21 | **T**ampering | **Graph Poisoning & False Relationship Injection** inflating/suppressing risk clusters | A-01, TB-3/5 | Medium | High | Graph is read-only analytical projection built solely from authoritative DB records; ledger parity verified via `verify_graph_reconciliation` | Low |
| T-22 | **T**ampering | **Entity Resolution Manipulation / False Customer Merging** via weak shared IP/device | A-08, TB-5 | Medium | High | Weak shared links (`SHARED_IP`, `SHARED_IDENTIFIER`) create reversible `EntityResolutionRecord`s with `legitimate_context`, never auto-merging customers | Low |
| T-23 | **T**ampering / **E**oP | **Cypher Injection** against optional Neo4j adapter | TB-4/5 | High | Critical | Strict `sanitize_cypher_identifier` allowlists (`ALLOWED_LABELS`, `ALLOWED_RELS`), regex key checks, strictly parameterized Bolt queries (`$ek`, `$lim`) | Low |
| T-24 | **D**enial of Service | **Unbounded Graph Traversal / Cycle Enumeration DoS** crashing API workers | TB-1/2 | High | Medium | Pydantic & service hard caps (`depth <= 3`, `max_depth <= 5`, `max_nodes <= 150`, `max_paths <= 20`), approximate `k`-pivot betweenness, SCC size caps | Low |
| T-25 | **I**nformation Disclosure | **Financial Relationship Data Leakage / Unrestricted Graph Export** | A-08, TB-2 | Medium | High | Separate `graph:read` and `graph:export` RBAC, object-level account access checks (`assert_account_access`), SHA-256 pseudonymous `IDENTIFIER` nodes, audited exports | Low |
| T-26 | **E**levation of Privilege | **Unauthorized Graph Policy Activation / Shadow-Mode Bypass / Lab Outage Abuse** | A-05, TB-2 | Medium | High | `graph:admin` RBAC + `simulation_mode=True` required for outage simulation & policy edits; shadow mode active by default until explicit approval | Low |
| T-27 | **R**epudiation | **Unauthorized AML Case Self-Approval / Evidence Tampering** | A-04, TB-2 | Medium | High | Dual separation of duties (`aml:write` vs `aml:review`), creator blocked from self-approval, SHA-256 hashed `AmlCaseEvidence`, append-only `AmlCaseHistory` | Low |
| T-28 | **D**enial of Service | **Cross-Module Alert Feedback Loops** (Graph -> SIEM -> Fraud -> Graph amplification) | A-06, TB-5 | Medium | Medium | Rule dedup fingerprints (`dedup_fingerprint`), bounded SIEM event cap per analytics job, shadow-mode separation until validated | Low |
| T-29 | **T**ampering | **UEBA Baseline Poisoning** by active attack bursts contaminating peer/entity baselines | A-06, TB-5 | Medium | High | Confirmed high/critical incident periods excluded (`incident_excluded_count`), cold-start sample minimum (`>= 5`), immutable `BaselineVersion` snapshots | Low |
| T-30 | **E**levation of Privilege / **R**epudiation | **Insider Investigation Self-Closure** or unapproved employee surveillance | A-04, TB-2 | Medium | High | Restricted `insider:read` / `insider:write` / `insider:review` RBAC separation, dual-control supervisor check (`investigator_user_id != supervisor_user_id`), no keystroke/chat capture | Low |
| T-31 | **T**ampering / **I**nformation Disclosure | **SSRF via External Threat Intel Feed Probes** (`API7:2023`) | A-07, TB-4 | High | Critical | `validate_external_url_safe()` blocks RFC1918, loopback, link-local, multicast, reserved IPs, and cloud metadata hostnames before HTTP requests | Low |
| T-32 | **I**nformation Disclosure | **Sensitive Token/Credential Exposure in API Telemetry Logs** (`API2`/`API8`) | A-02, TB-2 | High | High | Middleware redacts query parameters via `redact_sensitive_dict`, strips control chars, never records auth headers or request bodies | Low |
| T-33 | **D**enial of Service / **F**alse Lockout | **Over-Aggressive ATO Auto-Suspension** locking genuine travelling/VPN customers | A-06, TB-5 | Medium | High | Single-signal unfamiliar IP capped at `<= 28.0` (`LOW`), VPN/travel/NAT alternatives recorded, automatic permanent customer suspension permanently disabled | Low |
| T-34 | **T**ampering | **Threat Intel Feed Poisoning / Malicious STIX Payloads** | A-07, TB-4 | Medium | Medium | Safe JSON/STIX literal parsing without `eval`, expiration windows, confidence weighting, internal banking data never sent to external TI feeds | Low |
| T-35 | **T**ampering / **E**oP | **Circular Correlation Feedback Amplification** (derived unified risk re-ingested as primary evidence) | TB-5 | High | High | `FORBIDDEN_CIRCULAR_SOURCES` runtime rejection into `CorrelationDeadLetterRecord`, `EvidenceDependencyGroup` deduplication by `root_event_id` | Low |
| T-36 | **T**ampering | **Financial Exposure Double-Counting** across linked signals sharing a single transaction | A-06, TB-5 | Medium | High | Exact integer-paise calculation strictly over distinct `set(transaction_id)` values; floats prohibited | Low |
| T-37 | **E**levation of Privilege / **R**epudiation | **Single-Admin Unified Risk Policy Tampering** (weakening weights to suppress fraud controls) | A-05, TB-2 | High | High | Dual-control separation (`unified_risk:policy_write` vs `policy_review`), `author_user_id != reviewer_user_id`, immutable `UnifiedRiskPolicyVersion` & rollback | Low |
| T-38 | **T**ampering | **Autonomous ML/Risk Override Bypassing Maker-Checker** or ledger constraints | A-01, TB-3 | High | Critical | Hard-control precedence (`MAKER_CHECKER` / ledger failures force `>= 85.0` & `BLOCK_BY_EXISTING_POLICY`); correlation never modifies balances | Low |
| T-39 | **D**enial of Service | **Unbounded Cross-Domain Threat Hunting & Evidence Graph Exhaustion** | TB-1/2 | Medium | Medium | Bounded query caps (`limit <= 200`), Cytoscape `max_nodes <= 120`, bounded late-event reprocessing window | Low |
| T-40 | **T**ampering / **I**nformation Disclosure | **IPv4-Mapped IPv6 / DNS Rebinding / Redirect SSRF Bypass** (`API7:2023`) | A-07, TB-4 | High | Critical | `validate_external_url_safe()` checks `ip_obj.ipv4_mapped`, `socket.getaddrinfo`, userinfo `@`, `.local`/`.internal` suffixes, manual 3-hop redirect re-validation, `2 MiB` byte limit | Low |
| T-41 | **I**nformation Disclosure / **T**ampering | **Unapproved Analyst Feedback Contaminating Model/Policy Tuning** | A-06, TB-5 | Medium | Medium | `InvestigationFeedback` defaults `approved_for_tuning=False`, requiring separate authorized review before calibration changes | Low |
| T-42 | **T**ampering / **E**oP | **Malicious SOAR Playbook Injection or Infinite DAG Loop** | A-05, TB-2 | High | Critical | `yaml.safe_load` only (zero `eval`/`exec`), `ALLOWED_RESPONSE_ACTIONS` allowlist, Kahn DAG cycle detection, `soar:playbook_write` != `soar:playbook_activate` | Low |
| T-43 | **E**oP / **R**epudiation | **Response Self-Approval, Replay, or Post-Approval Parameter Tampering** | A-04, TB-2 | High | Critical | Strict `requester != approver`, TOTP MFA step-up required, `params_sha256` bound at request/approval/execution, replay blocked outside `PENDING_APPROVAL` | Low |
| T-44 | **T**ampering | **Duplicate Financial Containment Execution After Worker Crash/Retry** | A-01, TB-5 | High | High | Unique `SoarStepExecution` & `ResponseActionExecution` idempotency constraints + checkpoint resume preventing re-execution | Low |
| T-45 | **T**ampering / **I**nformation Disclosure | **Forensic Evidence Vault Tampering, Path Traversal, or Unsafe Parser/Download** | A-08, TB-2 | High | High | `resolve_safe_vault_path` `.is_relative_to(VAULT_ROOT)`, UUID keys, `5 MiB` cap, static read-only inspection (never executed), `X-Content-Type-Options: nosniff` | Low |
| T-46 | **T**ampering | **Premature Destruction or Tampered Export of Forensic Evidence** | A-08, TB-3 | Medium | High | `EvidenceLegalHold` + retention check blocks disposal (`403`); `build_evidence_export_package` verifies disk SHA-256 + custody hash chain before export | Low |
| T-47 | **R**epudiation | **Unauthorized Incident Closure or Integrity Severity Downgrade** | A-04, TB-2 | Medium | High | `incidents:close` role separation, open mandatory tasks block closure (`400`), `deterministic_control_locked` blocks downgrade below `HIGH` (`403`) | Low |
| T-48 | **T**ampering / **I**nformation Disclosure | **External Adapter SSRF via Live Shuffle/Wazuh Hook** | A-07, TB-4 | High | Critical | Simulation-only by default (`live_enabled=False`); live probes strictly routed through `fetch_optional_feed_with_ssrf_guard` + `_PinnedPublicSyncBackend` | Low |

---

## 4. Documented Limitations & Honest Security Caveats

- **Hash Chaining Limitation:** SHA-256 hash chaining on `audit_logs` provides tamper-evidence against application-level or partial DB modification, **not** cryptographic immutability against an attacker who compromises host root or DB superuser credentials and recomputes the entire chain. Enterprise Profile C should ship audit logs to external append-only/WORM storage.
- **Profile A Local Fallback:** Running SQLite in zero-Docker local development disables PostgreSQL row-level locking and network isolation; PostgreSQL via Docker Compose is required for concurrent multi-worker testing.
