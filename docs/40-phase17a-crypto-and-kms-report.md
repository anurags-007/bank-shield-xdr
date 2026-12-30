# BANK-SHIELD XDR — Phase 17A Cryptography & Secret Management Report (`v1.3.2-profile-a-lab-dev`)

**Document ID:** `DOC-40`  
**Branch:** `feat/v2.0-phase-17a-crypto`  
**Scope:** Envelope Encryption (`KeyManagementProvider`), AES-256-GCM MFA Secret Protection, Alembic `0013`, JWT Hardening, Key Rotation & `BSX-013` Reassessment

---

## 1. Cryptographic Architecture

```mermaid
flowchart TB
    subgraph External["External KEK Custody (Outside SQLite)"]
        PA["Profile A: LocalMasterKeyProvider<br/>(MASTER_KEK_B64 or Windows DPAPI / 0o600 File)"]
        PB["Profile B: OpenBaoTransitProvider<br/>(HTTPS/TLS + AppRole/Scoped Token — Fail Closed)"]
    end

    subgraph DEKs["Purpose-Separated DEKs (encryption_key_versions)"]
        D1["VAULT_AES_GCM (Forensic Evidence)"]
        D2["BACKUP_AES_GCM (DB Snapshots)"]
        D3["AUDIT_SIGNING (HMAC + Ed25519 Wrap)"]
        D4["MFA_SECRET_AES_GCM (User TOTP Secrets)"]
    end

    PA -->|Wrap/Unwrap AAD: dek:v1| D1 & D2 & D3 & D4
    PB -->|Transit Encrypt/Decrypt| D1 & D2 & D3 & D4

    D4 -->|AES-256-GCM AAD: mfa:v1 + user_id| MFA["users.mfa_secret (String 512)"]
    D1 -->|AES-256-GCM + atomic_write_restricted| VAULT["Forensic Vault (.gcm)"]
    D2 -->|AES-256-GCM| BKP["Encrypted Backups (.enc.bin)"]
```

### Purpose Separation & AAD Binding
- **DEK Wrapping AAD:** `dek:v1|{key_id}|{purpose}|{version}` — prevents cross-purpose key substitution.
- **MFA Secret AAD:** `mfa:v1|{user_id}|MFA_SECRET_AES_GCM|{key_id}` — prevents cross-user ciphertext substitution.
- **Nonces:** Cryptographically random 96-bit nonces (`os.urandom(12)`) generated per encryption operation.

---

## 2. Key-Management Threat Model & Controls

| Threat | Control Implemented | Verification |
|---|---|---|
| SQLite / DB dump exposes TOTP secrets | `User.mfa_secret` encrypted at rest (`mfa:v1:...`); plaintext rejected | `test_mfa_encrypted_at_rest_cross_user_and_tamper_rejected` |
| SQLite / DB dump exposes raw AES/HMAC DEKs | All DEKs wrapped by external KEK (`kek:v1:...` / `vault:v1:...`); unwrapped DEKs rejected | `test_legacy_plaintext_mfa_and_unwrapped_dek_migration_idempotent` |
| Cross-user MFA ciphertext copy-paste | AAD binds ciphertext to `user_id` + `key_id` | `KmsAccessDeniedError` verified |
| KMS outage bypasses MFA | Fail-closed `ProviderOutageError` -> HTTP `503` (never falls back to plaintext/local) | `test_jwt_validation_and_openbao_outage_fail_closed` |
| Weak / placeholder JWT signing secret | Rejects placeholders, `< 32` chars, `< 12` unique chars, `alg=none` in persistent envs | `test_jwt_validation_and_openbao_outage_fail_closed` |
| Crash during key rotation corrupts evidence | `atomic_write_restricted()` writes new `.gcm` before DB pointer update; old key kept `ROTATED` | `test_key_rotation_interrupted_recovery_and_backup_restore` |
| Unaudited key decryption / tampering | `record_key_audit()` emits `KEY_CREATED`, `KEY_DECRYPT_ACCESS`, `KEY_ROTATED`, `KEY_ACCESS_DENIED`, `KEY_PROVIDER_UNAVAILABLE` | Verified in `AuditLog` with zero secret leakage |

---

## 3. Database Migration `20261230_0013` & Rollback Policy

- **Revision:** `20261230_0013` (revises `20261225_0012`).
- **Schema Changes:** Expands `users.mfa_secret` (`String(64)` -> `String(512)`) and `encryption_key_versions.wrapped_key_b64` (`String(255)` -> `Text`) via `batch_alter_table`.
- **Data Migration:** Idempotently calls `migrate_legacy_unwrapped_deks()` and `migrate_plaintext_mfa_secrets()`, verifying round-trip decryption for every migrated secret without double encryption.
- **Downgrade Policy:** `downgrade()` raises `RuntimeError` to forbid automatic downgrade of encrypted MFA secrets or wrapped DEKs back to plaintext. Restore from pre-migration encrypted backup if rollback is required.
- **Historical Plaintext Exposure:** Pre-`0013` backups, SQLite WAL files, and SSD wear-leveling blocks may retain historical plaintext; operators upgrading legacy databases must rotate affected TOTP enrollments and re-encrypt archival backups.

---

## 4. `BSX-013` Closure & Evidence Matrix

| Sub-Component | Status | Evidence |
|---|---|---|
| MFA encryption at rest | **`VERIFIED_FIXED`** | `mfa_crypto.py`, `auth/router.py`, `0013`, `test_phase17a_crypto_kms.py` |
| Database key wrapping | **`VERIFIED_FIXED`** | `kms.py`, `zero_trust_crypto_privacy.py`, `observability_dr_devsecops.py`, `0013` |
| JWT configuration (`HS256`/`RS256` separation) | **`VERIFIED_FIXED`** | `config.py` (`validate_jwt_secret`, `validate_jwt_key_material`), `security.py` |
| Profile A key custody | **`VERIFIED_FIXED`** | Windows DPAPI CurrentUser (`DPAPI:`) or `BANKSHIELD_MASTER_KEK_B64` outside SQLite; missing key refuses auto-regeneration when encrypted DB exists. *(Note: On Linux without `BANKSHIELD_MASTER_KEK_B64`, `0o600` file is filesystem-permission-protected only, NOT OS-encrypted.)* |
| Key rotation and recovery | **`VERIFIED_FIXED`** | `atomic_write_restricted()`, `ROTATED` key retention, simulated crash test |
| Historical plaintext exposure | **`ACCEPTED_RESIDUAL_RISK`** | Documented in `DOC-39` & `DOC-40` (pre-`0013` backups/WAL/SSD) |
| Multi-worker behavior | **`PARTIALLY_FIXED`** | Multi-process SQLite WAL audit chain verified (`test_multi_process_audit_chain_integrity`); PostgreSQL row-level/advisory locking deferred to Phase 17B |
| Live OpenBao integration | **`BLOCKED`** | `OpenBaoTransitProvider` implemented (strict TLS, `follow_redirects=False`, AppRole expiry refresh, outage fail-closed), but live OpenBao server absent on Windows host |

---

## 5. Runtime & Phase 17B Host Readiness (Read-Only Assessment)
- **Python 3.12.10 Interpreter vs Dependencies:** `pip-audit` (`0` CVEs) covers installed PyPI dependencies only; Python `3.12.10` interpreter predates subsequent 3.12 security-only patches (e.g., `CVE-2026-7210`, `CVE-2026-6100`, `CVE-2026-4786`) and is retained in Profile A lab pending compatibility-tested runtime upgrade.
- **Host Hardware:** `15.43 GB` RAM, `298.97 GB` free disk (`C:`), `HypervisorPresent: True`, no WSL2 / Docker / PostgreSQL / Valkey installed. Phase 17B will require explicit approval to enable WSL2/Docker and run resource-capped containers (`core-db` profile: `postgres:16-alpine` `1024M` + `valkey:8-alpine` `256M`).
