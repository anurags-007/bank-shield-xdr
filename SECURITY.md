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
- Audit logs use **SHA-256 hash chaining** for tamper-evidence (note: external WORM storage is recommended in production/Enterprise profiles to protect against privileged host/DB compromise).
