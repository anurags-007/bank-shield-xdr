# BANK-SHIELD XDR — Final Security Assessment (`v1.3.0-profile-a-lab`)

**Document ID:** `DOC-37`  
**Findings Register:** [`security/findings-register.json`](../security/findings-register.json)  
**Scope:** Application Security Controls, Static Analysis, Dependency Audits & Honest Residual Risks

---

## 1. Automated Security Scanners Executed

| Scanner / Check | Status on Host | Exact Scope & Observed Result |
|---|---|---|
| **Ruff (`ruff check app tests`)** | Executed | `0` lint/code-hygiene errors across backend app & test suites |
| **Bandit (`bandit -r app -q`)** | Executed | `0` high/medium/low security issues across `backend/app` |
| **`pip check`** | Executed | `No broken requirements found` |
| **`pip-audit --vulnerability-service osv`** | Executed | `No known vulnerabilities found` (394 SBOM components verified) |
| **`npm audit --omit=dev`** | Executed | `found 0 vulnerabilities` |
| **Regex Secret & Path Hygiene Scan** | Executed | `0` private key literals or tracked `.env`/`.db`/`.pem`/`.key` files |
| **Playwright Passive Auth & RBAC E2E** | Executed | Verified TOTP MFA login, `auditor` HTTP `403`, `0` runtime console/500 errors |
| **`Gitleaks` / `Semgrep` / `OWASP ZAP` / `Trivy` / `Grype` / `Syft`** | `BLOCKED` | CLIs absent on Windows workstation (`NOT_FOUND`); never fabricated |

---

## 2. Security Controls Independently Verified

1. **Authentication & TOTP Replay Defense:** Argon2id password hashing + global monotonic `(user_id, time_step)` TOTP lock (`20261225_0012`) blocking intra-window cross-purpose replay; zero OTP digests emitted to logs (`FIND-001`, `FIND-002`, `FIND-P11-001`).
2. **JWT, Sessions & RBAC:** 8h session TTL, immediate logout revocation, `invalidate_rbac_cache` wired into `lock_user`/`unlock_user` (`FIND-P12-002`), object-level `simulated_customer` access checks (`HTTP 403` IDOR block verified in Scenario E), `auditor` write denial, and `transactions:risk_review` separation from `super_admin` (verified in Scenario F).
3. **SSRF & Network Isolation:** `_PinnedPublicSyncBackend` (`threat_intel_feeds.py`, `api_security.py`) resolves DNS pre-connect, blocks RFC1918/loopback/link-local/IPv4-mapped IPv6/metadata IPs, disables environment proxies (`trust_env=False`), pins sockets with TLS SNI preservation, and caps bodies at 2 MiB.
4. **Search & Rule Safety:** `_parse_restricted_hunt_query` enforces strict field allowlisting and rejects `;`, `--`, `eval(`, `union`, etc. with HTTP `400` (`FIND-P12-001`). YAML SIEM rules and SOAR DAG playbooks use `yaml.safe_load` cleanly.
5. **Financial Integrity:** `BigInteger` paise balances, double-entry journal parity (`DELTA_PAISE=0`), Maker-Checker self-approval HTTP `403`, `payload_hash` tamper binding, and optimistic locking (`409` on 8-thread race).
6. **Cryptography, Forensics & DR:** AES-256-GCM vault & backup encryption (96-bit unique nonces + `key_id` AAD), Ed25519 signed Merkle checkpoints (`scripts/verify_checkpoint.py`), legal holds, and isolated 13-stage DR drill (`0.379s–0.438s`).

---

## 3. Documented Residual Risks (Open / Host-Blocked)

1. **`FIND-P11-003` (Signer PKI Trust):** Release manifest Ed25519 signature proves bundle integrity under the shipped public key; external CA/HSM/Sigstore signing is required for distributed production releases.
2. **`FIND-003` (Local Anchor WORM):** Local file-system anchors report `is_true_worm=False` / `NOT_LIVE_VERIFIED` until backed by immutable cloud object lock / WORM storage.
3. **`FIND-P11-004` / `FIND-P12-004` (Host-Blocked Tooling & Profile B):** Live `PostgreSQL`, `Docker`, `Wazuh`, `OpenSearch`, `Neo4j`, `OWASP ZAP`, `Semgrep`, `Gitleaks`, `Trivy`, and `Grype` execution awaits Linux/Docker runner.
