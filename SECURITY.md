# Security Policy — BANK-SHIELD XDR

## Scope & Safe Laboratory Boundaries
BANK-SHIELD XDR (`v2.1.0-live-lab-rc.1` candidate, preserving stable `v1.3.1-profile-a-lab` and `v2.0.0-live-lab-rc.2`) is a **cybersecurity laboratory, live host telemetry (Windows `Application`/`System`/`Defender/Operational`/`PowerShell/Operational` Profile A), FIM, strict SemVer CVE/KEV/EPSS, and fraud intelligence research platform**.
- Never connect this software to real banking networks, payment switches (UPI/NPCI/SWIFT), or live customer PII.
- Never expose the local SOC dashboard or API publicly; bind all Profile A services to `127.0.0.1`.
- All high-impact response actions and Fraud/Network ML predictions default to **human-in-the-loop approval or shadow mode**.
- Operating modes (`LIVE`, `REPLAY`, `SIMULATION`, `TEST`) remain strictly isolated; `LIVE` mode refuses silent fallback to synthetic telemetry when collectors disconnect.
- FIM baseline approvals enforce separation of duties (`config:approve` on `soc_manager`; denied `403` to `super_admin` and `auditor`).
- Threat hunting queries (`POST /api/v1/threat-hunting/search`) enforce an allowlisted field grammar (`_parse_restricted_hunt_query`), rejecting unsafe operators with HTTP `400`.
- User account lock/unlock (`POST /api/v1/users/{id}/lock|unlock`) immediately flushes in-process RBAC caches and revokes active sessions.

## Reporting a Vulnerability
Do **not** open public GitHub Issues with exploit details, secrets, or reproduction payloads.
1. Use **GitHub Private Vulnerability Reporting** (`Security -> Advisories -> New draft security advisory`) on `anurags-007/bank-shield-xdr`, which is enabled on this repository.
2. Include affected component/version, minimal reproduction steps, and impact assessment.

## GitHub Repository Security Controls
- **Enabled:** GitHub Secret Scanning, Push Protection, Dependabot Vulnerability Alerts, Dependabot Automated Security Updates, and Private Vulnerability Reporting.
- **Automated CI:** Ruff, Bandit, `pip-audit`, `npm audit`, `cargo clippy`, `cargo-audit`, `cargo-deny`, `go vet`, `go test -race`, `gosec`, Semgrep SAST, OWASP ZAP Baseline, and SHA-256 manifest verification.
- **Plan/Host Limitations:** Local `docker-compose.enterprise-lab.yml` Profile B runtime containers remain `BLOCKED` on Docker-less Windows hosts; OWASP ZAP Baseline is passive scanning only and does not replace an independent human penetration test.

## Security Advisories
- **`v2.1.0-live-lab-rc.1` Pre-Release Hardening (`feat/v2.1-enterprise-soc-evolution` / PR #29):** Defaulted to `OPERATING_MODE=LIVE` and `SIMULATION_MODE=false` with isolated mode namespaces (`live/`, `simulation/`, `replay/`, `test/`); replaced auto-seeded shared passwords in `LIVE` with loopback-restricted single-use `.bootstrap_setup_token` setup, mandatory superadmin TOTP, 8 SHA-256 hashed single-use recovery codes, operator lifecycle/rotation controls, and same-origin/CORS CSRF protection (`CSRF_ORIGIN_BLOCKED`); added single-use agent enrollment tokens (`POST /agents/enrollment-tokens` -> revocable `bsxag_...` credentials) and strict `agent_id` identity isolation (`20261231_0017`–`0018`, blocking cross-agent spoofing with `403` + audit log across heartbeats/inventory/batch-ingest); tightened Valkey-outage local fallback limits on auth/MFA & mutating banking tiers (`x-ratelimit-mode: valkey-fallback-restricted`); added Sigma AST depth/token/length bounds, FIM path traversal/bare-root rejection, Go `http.Transport` `Proxy: nil`, blocking OWASP ZAP CI (`.zap/rules.tsv`), and closed all CodeQL alerts (`0` open alerts).
- **`v2.0.0-live-lab-rc.1` Security Closure:** Upgraded Rust `bsx-py` dependency `pyo3` (`0.23.5 -> 0.29.3`, resolving `GHSA-36hh-v3qg-5jq4`), enforced non-root `USER 101` in `frontend.Dockerfile` (`DS-0002`), remediated `G104`/`G703` in `services/go-telemetry/`, and added SSRF scheme/redirect checks on `/api/v1/system/operations-status`.
- **`v1.3.1-profile-a-lab` Hardening Advisory:** Users of `v1.0.0-profile-a-lab` through `v1.3.0-profile-a-lab` should upgrade promptly to `v1.3.1-profile-a-lab` or `v2.0.0-live-lab-rc.1`. See [`release/ADVISORY_v1.3.1.md`](release/ADVISORY_v1.3.1.md) and [`docs/37-final-security-assessment.md`](docs/37-final-security-assessment.md).

## Cryptographic & Secret Hygiene
- Secrets must never be committed to Git. Use `.env` (gitignored) derived from `.env.example`.
- Password hashing uses **Argon2id**.
- `User.mfa_secret` is encrypted at rest with **AES-256-GCM** (Alembic `20261230_0013`) bound via AAD to `(user_id, MFA_SECRET_AES_GCM, key_id)` with external Master KEK custody (Windows DPAPI or restricted `0600` key file in Profile A; OpenBao Transit blueprint for Profile B, blocked locally until tested against live OpenBao).
- TOTP step-up MFA enforces a **global monotonic single-use** `totp_used_steps` lock (`(user_id, time_step)`).
- Rust `bsx-core` / `bsx-py` zeroizes Rust-owned key/plaintext buffers (`zeroize`), enforces `#![forbid(unsafe_code)]`, and replaces untrusted Python `re` rule evaluation with Rust linear-time automata.
- Audit logs use **SHA-256 hash chaining** plus **Ed25519 asymmetrically signed Merkle Checkpoints**, offline verifiable via `scripts/verify_checkpoint.py`. Local anchors report `is_true_worm=False` until backed by external S3 Object Lock WORM storage.
