# Security Advisory — BANK-SHIELD XDR `v1.3.1-profile-a-lab`

**Advisory Date:** 2026-12-27  
**Affected Releases:** `v1.0.0-profile-a-lab` through `v1.3.0-profile-a-lab`  
**Patched Release:** `v1.3.1-profile-a-lab`  
**Identifier Policy:** Internal project release advisory (no CVE identifiers assigned).

> [!IMPORTANT]
> **Upgrade Recommendation:** All users running `v1.0.0-profile-a-lab` through `v1.3.0-profile-a-lab` are recommended to upgrade to **`v1.3.1-profile-a-lab`** (or merge the `main` release commit). Never expose unpatched laboratory instances to untrusted networks.

---

## 1. General Security Impact

An independent internal security assessment (Phases 15 and 15B) identified `14` actionable security weaknesses (`6` High, `6` Medium, `2` Low) and `1` residual laboratory design note (`BSX-013`) across prior releases. In laboratory threat scenarios, these weaknesses could have allowed authenticated MFA downgrade/replay, persistent SSE stream sessions after logout, incomplete SSRF/TLS validation in external adapters and OIDC JWKS checks, cross-actor transaction metadata disclosure via unscoped idempotency keys, concurrent refresh-token reuse races, CPU exhaustion via malicious SIEM regex rules, unauthorized background job execution, lingering unencrypted temporary vault files, signed 64-bit financial ceiling errors, or absent Content-Security-Policy / middleware protections.

All **14 actionable findings** have been remediated and verified in `v1.3.1-profile-a-lab`.

## 2. Summary of Mitigations in `v1.3.1-profile-a-lab`

- **Authentication, MFA & Sessions:** Step-up password + single-use TOTP verification and sibling-session revocation prior to active MFA reset; single-use TOTP consumption and attempt lockout on login and DR/approval actions; atomic single-use refresh rotation preserving the 8-hour session ceiling; replacement of URL query tokens on `/api/v1/siem/stream` with 30s single-use tickets (`POST /api/v1/siem/stream-ticket`), 64-subscriber limits, and continuous session re-validation.
- **Authorization, Ledger Integrity & Egress Controls:** Actor-scoped transaction idempotency and account ownership verification; `system:admin` enforcement on `/api/v1/system/jobs/*`; realistic signed 64-bit transaction (`10^13` paise) and cumulative balance (`10^14` paise) ceilings alongside atomic reversal locking; pre-connect DNS-pinned SSRF checks and strict TLS verification for OIDC JWKS and external SIEM adapters.
- **SIEM Rules, Forensics, Middleware & Containers:** Structural regex safety checks rejecting nested quantifiers, quantified alternations, backreferences, and lookarounds; removal of unencrypted evidence blobs after AES-256-GCM encryption alongside atomic restricted writes and isolated temporary backup snapshots; authenticated `/metrics`, strict `Content-Security-Policy`, correlation ID sanitization, bounded rate-limiter buckets, streamed request body caps, HTML escaping on forensic reports, and an unprivileged Nginx deployment configuration.

## 3. Temporary Mitigations & Remaining Laboratory Limitations

- If immediate upgrade is not possible, restrict laboratory listeners strictly to `127.0.0.1`, disable external SIEM adapter polling and OIDC federation, and keep SIEM rule creation restricted to trusted administrators.
- **Remaining Limitations (`v1.3.1-profile-a-lab`):**
  - Profile A uses local database-resident wrapped key storage (`LOCAL_KEY_STORE_SIM`), unencrypted DB-column `User.mfa_secret`, and ephemeral per-process JWT secrets when `JWT_SECRET_KEY` is omitted in non-production environments (`BSX-013`). Production deployments must use an external KMS/HSM and explicit secrets.
  - Python `re` remains a backtracking NFA engine despite structural regex rejections; linear-time guarantees require integrating `google-re2`.
  - File overwrite + unlink on SSD storage does not guarantee physical flash erasure.
  - Local audit anchors remain marked `is_true_worm=False` / `NOT_LIVE_VERIFIED` until backed by immutable external storage.
  - Container/OS security scanners (`Semgrep`, `Gitleaks`, `Trivy`, `Grype`, `Syft`, `OWASP ZAP`) and live Profile B containers (`PostgreSQL`, `Docker`, `Wazuh`, `OpenSearch`, `Keycloak`, `Neo4j`) were unavailable on the Windows verification host (`BLOCKED`).
