# BANK-SHIELD XDR v1.3.1-profile-a-lab Release Notes (Sanitized Security Release)

**Release Version:** `v1.3.1-profile-a-lab` (Sanitized Security Hardening Release)  
**Baseline:** `v1.3.0-profile-a-lab` (`6232f22` / `3799045` LICENSE update)  
**Security Advisory:** [`release/ADVISORY_v1.3.1.md`](ADVISORY_v1.3.1.md) | **Assurance Summary:** [`docs/37-final-security-assessment.md`](../docs/37-final-security-assessment.md)  
**Tagline:** *Detect. Correlate. Investigate. Protect.*

## Summary of Security & Stability Hardening
1. **Authentication, MFA & Session Lifecycle Hardening:**
   - Required verified password + single-use TOTP step-up before resetting active MFA configurations, revoking sibling sessions upon reset.
   - Enforced single-use monotonic TOTP consumption and failed-attempt lockout across login and privileged/DR approvals.
   - Implemented atomic conditional refresh-token rotation while preserving the 8-hour Zero Trust root session ceiling.
   - Replaced query-string SSE authentication with short-lived (30s) single-use tickets (`POST /api/v1/siem/stream-ticket`), bounded subscriber concurrency (`64`), and continuous session/role/TTL re-validation during active streaming.
2. **Authorization, Banking Integrity & Outbound Egress Controls:**
   - Enforced actor-scoped transaction idempotency and explicit account access verification (`409` on cross-actor collision).
   - Restricted background job queue enqueue/process/cancel operations to `system:admin`.
   - Added realistic signed-64-bit safe ceilings (`1e13` paise per transaction, `1e14` paise cumulative account balance) and atomic state locking for concurrent transaction reversals.
   - Enforced DNS-pinned SSRF checks on OIDC JWKS retrieval and external SIEM adapters with strict TLS verification.
3. **Rule Engine, Forensics, Middleware & Container Hardening:**
   - Hardened SIEM regex compilation against nested quantifiers, backreferences, and lookarounds (`128`-char pattern / `1024`-char input caps).
   - Removed lingering unencrypted vault blobs post-AES-256-GCM encryption via atomic restricted writes and private temp snapshots; added HTML escaping on incident report templates.
   - Authenticated Prometheus `/metrics`, enforced `Content-Security-Policy`, validated `X-Correlation-ID`, bounded rate-limit state, protected streamed/chunked request body sizes, and added `frontend/nginx.conf` for unprivileged Nginx deployments.

## Independent Verification & Public Key Instructions
- Verified in Profile A laboratory (`64/64` pytest, `10/10` Vitest, `0` Ruff/Bandit/`pip-audit`/`npm audit`/`tsc`, `7/7` flagship scenarios `DELTA_PAISE=0` + `0.214s` scenario DR RTO, clean isolated install `0.265s` DR RTO).
- Verify manifest integrity locally with Python `cryptography` against `release/release-manifest.sig.json` (signed with an offline external Ed25519 key kept outside the repository; `source_commit` references the reviewed pre-manifest source commit without circular hashing), and run `sha256sum -c release/SHA256SUMS.txt` (Linux) or `scripts/verify-release.ps1` (Windows).
- *Non-Certification Disclaimer:* Laboratory validation does not represent formal regulatory certification or production banking authorization.
