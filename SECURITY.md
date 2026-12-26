# Security Policy — BANK-SHIELD XDR

## Scope & Safe Lab Usage
BANK-SHIELD XDR is a **banking cybersecurity research and simulation platform**.
- Never connect this software to real banking networks, payment switches (UPI/NPCI/SWIFT), or live customer PII.
- Never deploy demonstration or development configurations directly onto the public internet.
- All response actions (account holds, freezes, endpoint isolation) default to **simulation mode** and require explicit human approval.

## Reporting a Vulnerability
If you discover a security issue in BANK-SHIELD XDR:
1. Do **not** open a public issue with exploit details.
2. Document reproduction steps, affected component/version, and impact.
3. Contact the repository maintainers privately per project governance.

## Cryptographic & Secret Hygiene
- Secrets must never be committed to Git. Use `.env` (gitignored) derived from `.env.example`.
- Password hashing uses **Argon2id**.
- Forensic vault blobs and database backups support **AES-256-GCM** envelope encryption with unique 96-bit nonces and key-version rotation metadata (`key_id`).
- Audit logs use **SHA-256 hash chaining** plus signed **HMAC-SHA256 Merkle Checkpoints** (`audit_anchors/`) for tamper-evidence (note: local checkpoints set `is_true_worm=False`; external WORM/HSM storage via Profile C is required to protect against privileged host/DB root compromise).
- Technical compliance mappings and laboratory DR drills do **not** constitute regulatory approval or certification by RBI, CERT-In, PCI SSC, or ISO auditors.
