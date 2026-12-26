# BANK-SHIELD XDR — Banking Security Use-Case Catalog (`v1.3.0-profile-a-lab`)

**Document ID:** `DOC-32`  
**Scope:** End-to-End Mapping of 17 Banking Cyber & Fraud Use Cases

---

| # | Use Case | Business Problem | Required Telemetry | Detection & Control Implementation | Demo / Test Ref | Limitations & Live Prerequisites |
|---|---|---|---|---|---|---|
| 1 | **Account Takeover (ATO)** | Compromised credentials/OTP followed by fraudulent payout | Auth logs, IP/geo, device fingerprint, session | 18 ATO indicators (`ATO-*`), `BS-AUTH-*`, `CORR7-ATO-001`..`005` | Scenario A | GeoIP/ASN uses local lab metadata until live MaxMind/MISP configured |
| 2 | **Unauthorized Banking Access** | Cross-customer / IDOR account viewing or modification | API telemetry, RBAC session claims | Backend object-level ownership (`assert_account_access`), HTTP `403`, `API-001` | Scenario E | Requires real customer identity provider (`Keycloak`) in Profile B |
| 3 | **Suspicious Digital Payments** | High-value anomalous UPI/IMPS/NEFT/RTGS payouts | Transactions, channel, historical velocity | 32-feature Fraud ML + `RISK_REVIEW` gate (`fraud_api.py`) | Scenario A / F | Synthetic fraud prevalence does not equal production fraud rates |
| 4 | **Mule Account Networks** | Pass-through layering accounts with shared devices | Ledger transfers, devices, beneficiaries | NetworkX graph projection + `MULE-001`–`015` + merchant hub filter | Scenario B | Neo4j CE live DB optional (`BLOCKED` on Windows); NetworkX live |
| 5 | **Fraudulent Beneficiary Activity** | Rapidly added beneficiary followed by immediate drain | Beneficiary registrations + cooling timer | Cooling-period enforcement (`cooling_until`) + `BS-BANK-013` + ML feature | Scenario A | Requires live CBS beneficiary webhook in production |
| 6 | **Insider Threats** | Employee abusing access for bulk queries or collusion | Employee audit logs, maker/checker events | 18 insider indicators (`INS-01`..`18`), dual-control supervisory review | Scenario C | Privacy-minimized (`employee_ref`); excludes keystroke surveillance |
| 7 | **Maker-Checker Abuse** | Single employee creating and approving same payout | `TransactionApproval`, `created_by_user_id` | Hard backend HTTP `403` self-approval block + `payload_hash` lock | Scenario F | Deterministic backend guard cannot be disabled by ML |
| 8 | **Privileged Account Misuse** | Break-glass / super-admin misuse or stale lock cache | IAM audit, PAM JIT grants, lock mutations | `invalidate_rbac_cache` on lock/unlock, 8h TTL, PAM JIT approvals | `test_phase12` | HSM-backed hardware PAM vault (`OpenBao`) `BLOCKED` on host |
| 9 | **OWASP API Security** | BOLA, rate abuse, SSRF probing, malformed payloads | `ApiTelemetry`, OpenAPI inventory | `StrictSchema` (`extra="forbid"`), sliding-window 429, `_PinnedPublicSyncBackend` | Scenario E | Containerized WAF (`Nginx`/`ModSecurity`) optional |
| 10 | **Endpoint Threats** | Malware/ransomware indicators on CBS/teller hosts | Wazuh JSON / Linux `auditd` / WinEvent | 15 `ENDPOINT_*` categories + `SOAR SIMULATE_ENDPOINT_ISOLATION` | Scenario D | Live Wazuh agent `BLOCKED`; harmless telemetry JSON verified |
| 11 | **Network Threats** | C2 beacons, suspicious egress, DNS tunneling | Suricata EVE / Zeek JSON | 15 `NETWORK_*` categories + `STIX 2.1` IOC sweep (`threat_intel_feeds.py`) | Scenario D | Live Suricata/Zeek sensors `BLOCKED`; fixture parsers verified |
| 12 | **Data Exposure & Privacy** | Unredacted secrets/PAN in logs or DPDP breach SLA risk | Event normalizer, DPDP assets/requests | `redact_sensitive_dict`, masked PAN/phone, DPDP DSR & breach SLA tracker | `test_phase9` | Organizational DPO sign-off & legal notices required in production |
| 13 | **Financial Integrity Failures** | Race conditions, duplicate replays, float drift | Ledger journal entries, idempotency keys | `BigInteger` paise, double-entry invariant, optimistic lock `version`, idempotency | Scenario F | Verified on SQLite WAL; PostgreSQL `SERIALIZABLE`/pool pending live PG |
| 14 | **Incident Response** | Disconnected manual triage delaying containment | Correlated signals, incidents, SLAs | 17-state NIST CSF 2.0 workflow, mandatory tasks, SLA tracking | Scenarios A, D | External pager/ticketing webhooks disabled in offline mode |
| 15 | **Digital Forensics** | Tampered evidence breaking admissibility/audit | Vault blobs, custody events, legal holds | SHA-256 chain, AES-256-GCM encryption, tamper export block, legal hold | Scenario D | Local vault storage (`is_true_worm=False`) vs external WORM |
| 16 | **Security Governance (GRC)** | Fragmented compliance posture across frameworks | Control links, audit checkpoints, SBOM | 16 frameworks, 110 controls (5-track), Ed25519 checkpoints, 5x5 risks | `test_phase9/10` | `formal_compliance_status = NOT_CERTIFIED_LAB_ONLY` |
| 17 | **Disaster Recovery & Continuity** | Ransomware/DB corruption violating RTO/RPO | Backups, key store, recovery drills | AES-256-GCM backups + isolated 13-stage restore + `DELTA_PAISE=0` verify | Scenario G | Verified on local isolated SQLite (`0.379s`–`0.438s`); PG pending |
