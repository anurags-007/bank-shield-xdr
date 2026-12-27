# Security Policy — BANK-SHIELD XDR

## Scope & Safe Lab Usage
BANK-SHIELD XDR is a **banking cybersecurity research and simulation platform**.
- Never connect this software to real banking networks, payment switches (UPI/NPCI/SWIFT), or live customer PII.
- Never deploy demonstration or development configurations directly onto the public internet.
- All response actions (account holds, freezes, endpoint isolation) default to **simulation mode** and require explicit human approval.
- Threat hunting queries (`POST /api/v1/threat-hunting/search`) use a strict server-side allowlisted field grammar (`_parse_restricted_hunt_query`) and reject unsafe operators/fields with HTTP `400` (never dynamic SQL or `eval`).
- User account lock/unlock actions (`POST /api/v1/users/{id}/lock|unlock`) immediately flush the in-process RBAC cache alongside persistent session revocation.

## Reporting a Vulnerability
If you discover a security issue in BANK-SHIELD XDR:
1. Do **not** open a public issue with exploit details.
2. Document reproduction steps, affected component/version, and impact.
3. Contact the repository maintainers privately per project governance.

## Security Advisories
- **`v1.3.1-profile-a-lab` Hardening Advisory:** Releases `v1.0.0-profile-a-lab` through `v1.3.0-profile-a-lab` contain remediated authentication, session, authorization, SSRF, integer-overflow, ReDoS, forensic file-retention, and middleware weaknesses addressed in **`v1.3.1-profile-a-lab`**. Users of prior releases are advised to upgrade promptly. See [`release/ADVISORY_v1.3.1.md`](release/ADVISORY_v1.3.1.md) and [`docs/37-final-security-assessment.md`](docs/37-final-security-assessment.md).

## Cryptographic & Secret Hygiene
- Secrets must never be committed to Git. Use `.env` (gitignored) derived from `.env.example`.
- Password hashing uses **Argon2id**.
- TOTP step-up MFA uses a **global monotonic single-use** `totp_used_steps` lock (`(user_id, time_step)`) across all sensitive purposes, preventing cross-purpose or older-step intra-window replay; OTP codes and unsalted OTP hashes are never stored or logged.
- Release manifests (`release/release-manifest.json`) are signed with Ed25519 for integrity verification against the bundled public key; production distribution requires an independently trusted CA/HSM signer identity (`FIND-P11-003`).
- Forensic vault blobs and database backups use **AES-256-GCM** envelope encryption with unique 96-bit nonces and AAD (`key_id`) rotation metadata.
- Audit logs use **SHA-256 hash chaining** plus **Ed25519 asymmetrically signed Merkle Checkpoints** (`audit_anchors/`), offline verifiable via `scripts/verify_checkpoint.py`. Historical HMAC checkpoints are preserved with explicit algorithm distinction; local anchors remain explicitly marked `is_true_worm=False` / `external_worm_status="NOT_LIVE_VERIFIED"` until connected to external WORM storage.
- OIDC JWKS verification restricts tokens to `("RS256", "ES256", "EdDSA")` with PKCE S256, `state`, `nonce`, and key rotation checks.
- Live RBAC enforces Zero Trust runtime policies: 8-hour session TTL, read-only `auditor` mutating denial, and step-up MFA requirement when entity risk >= 85.
- Technical compliance mappings and laboratory DR drills do **not** constitute regulatory approval or certification by RBI, CERT-In, PCI SSC, or ISO auditors.
