# Security Advisory — BANK-SHIELD XDR `v2.0.0-live-lab-rc.2`

**Advisory Date:** 2026-12-31  
**Affected Prerelease:** `v2.0.0-live-lab-rc.1` (and prior unpatched `main` revisions before PR #27)  
**Patched Prerelease:** `v2.0.0-live-lab-rc.2`  
**Stable Baseline Preserved:** `v1.3.1-profile-a-lab`

> [!IMPORTANT]
> **Upgrade Recommendation:** All laboratory deployments evaluating `v2.0.0-live-lab-rc.1` should upgrade to **`v2.0.0-live-lab-rc.2`** to receive ReDoS linear-time `google-re2` enforcement, expanded SSRF/CGNAT/IPv6/proxy protections, Go collector concurrency/recovery hardening, runtime `pillow` removal, and `LIVE`-mode synthetic endpoint isolation.

---

## 1. Remediated Findings in `v2.0.0-live-lab-rc.2`

| Category | Severity | Summary of Fix |
|---|---|---|
| **SSRF & DNS Rebinding (`py/full-ssrf` + CGNAT/IPv6)** | Critical / High | Enforced exact allowlists, HTTPS-only, `require_https` on external SIEM adapters, `not ip_obj.is_global`, CGNAT `100.64.0.0/10` + NAT64/6to4/Teredo checks, backslash/userinfo/control-char rejection, `trust_env=False` on OpenBao & HTTP adapters, and strict `/healthz`/`[::1]`/`64 KiB` bounds on `operations-status`. |
| **SIEM ReDoS & Rust Quantifier Parity** | High | Integrated `google-re2==1.1.20261208` with bounded caching (`maxsize=256`), aligned `bsx-core` quantifier ceiling (`<= 1`), and removed polynomial backtracking in threat-hunting split expressions. |
| **Secret Logging & Exception Sanitization** | High / Medium | Removed cleartext seed credentials, added DSN/Bearer/KV scrubbing in structured logs and `sanitize_exception_message`, stripped sensitive `input` values from HTTP 422 errors, and validated `KEY-...` IDs against DB records. |
| **Supply Chain (`pillow 13.0.0` / `CVE-2026-137940`)** | Medium | Removed `reportlab`/`pillow` (no PyPI patch available; unused at runtime) from `.venv` and isolated offline report scripts to `scripts/requirements-reporting.txt`. |
| **Go Telemetry Concurrency & Spool Recovery** | Medium | Added close-safe `queueMu`, startup `ReplayPendingFromSpool`, invalid `MaxRetries` bounds rejection, atomic checkpoint writes, `slog` sanitization, and `gosec`/`govulncheck` `0`-issue verification. |
| **Operating-Mode Isolation & Headers** | Medium | Forced `OPERATING_MODE=LIVE -> simulation_mode=False`, gated `/simulation/generate` & `/synthetic-telemetry/generate` behind non-`LIVE` checks, and added `Cross-Origin-Resource-Policy: same-origin` + `HEALTHCHECK`. |

## 2. False Positive & Residual Risk Disposition
- **CodeQL Alert #5 (`py/weak-sensitive-data-hashing`):** Verified false positive on `canonical_sha256()` (`backend/app/core/security.py:178`) hashing boolean `mfa_verified` and constant `MFA_SECRET_AES_GCM` inside `AuditLog` hash chaining (passwords use Argon2id; MFA seeds use AES-256-GCM). Dismissed on GitHub with test evidence.
- **Laboratory Boundaries Remain In Effect:** Not certified for live banking production; Profile B enterprise stack (`OpenBao`, `Keycloak`, `Wazuh`, `OpenSearch`, `Neo4j`) remains locally blocked without Docker/Linux containers, and elevated Windows telemetry channels + independent human penetration testing remain pending.
