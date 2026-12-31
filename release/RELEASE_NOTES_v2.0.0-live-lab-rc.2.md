# BANK-SHIELD XDR v2.0.0-live-lab-rc.2 Release Notes (Security-Hardened Release Candidate)

**Release Version:** `v2.0.0-live-lab-rc.2` (Pre-release)  
**Baseline:** `v2.0.0-live-lab-rc.1` (Stable Baseline `v1.3.1-profile-a-lab` preserved)  
**Security Advisory:** [`release/ADVISORY_v2.0.0-rc.2.md`](ADVISORY_v2.0.0-rc.2.md) | **Audit Summary:** [`docs/43-v3-security-audit-and-live-ops-report.md`](../docs/43-v3-security-audit-and-live-ops-report.md)  
**Documentation Portal:** <https://anurags-007.github.io/bank-shield-xdr/>

## Security Hardening & Bug Closure Highlights
1. **Complete CodeQL Remediation & Alert #5 Closure (`0` Open Alerts):**
   - Closed all 13 actionable CodeQL alerts across SSRF (`py/full-ssrf`), ReDoS (`py/polynomial-redos`, `py/regex-injection`), exception disclosure (`py/stack-trace-exposure`), and cleartext logging (`py/clear-text-logging-sensitive-data`).
   - Independently verified and dismissed CodeQL Alert #5 (`py/weak-sensitive-data-hashing` on `canonical_sha256`) as a documented false positive — only boolean `mfa_verified` and constant label `MFA_SECRET_AES_GCM` entered tamper-evident `AuditLog` hash chaining, while passwords use **Argon2id** and MFA seeds use **AES-256-GCM**.
2. **SSRF, IPv6/CGNAT & Proxy Isolation (`api_security.py`, `kms.py`, `adapters.py`, `system.py`):**
   - Extended `_is_non_public_ip()` with `not ip_obj.is_global` and transition unpacking (`ipv4_mapped`, `sixtofour`, `teredo`, NAT64 `64:ff9b::/96`), closing CGNAT (`100.64.0.0/10`) and IPv6 transition bypasses alongside backslash, userinfo, and control-character URL rejection.
   - Enforced `trust_env=False`, metadata IP/hostname checks, and sanitized outage errors in `OpenBaoTransitProvider`.
   - Enforced HTTPS (`require_https=True`), reconstructed URL dialing, and `256 KiB` size caps on external SIEM adapters (`WazuhAdapter`, `OpenSearchAdapter`), and IPv6 `[::1]` + health-path + `64 KiB` cap hardening on `/api/v1/system/operations-status`.
3. **Linear-Time RE2, Rust Parity & Single-Pass SIEM Batching (`rule_engine.py`, `bsx-core`):**
   - Pinned `google-re2==1.1.20261208` with bounded `@lru_cache(maxsize=256)` so pathological patterns evaluate strictly linearly with no unsafe `re` backtracking fallback.
   - Aligned Rust `bsx-core` quantifier cap (`unbounded_quants <= 1`) with Python RE2 and consolidated `run_detection_pipeline` into a single shared `CompiledRuleSet` evaluation per batch.
4. **Runtime Pillow CVE-2026-137940 Isolation & Secret Redaction (`logging.py`, `main.py`, `config.py`, `setup.ps1`):**
   - Removed `reportlab` and `pillow 13.0.0` (`CVE-2026-137940` / `GHSA-rr9w-vmjp-9cg9`) from the runtime environment (zero runtime imports) and isolated offline audit PDF/Excel tooling into `scripts/requirements-reporting.txt` (`.venv-reports/`), yielding `0` known runtime `pip-audit` vulnerabilities.
   - Added DSN/Bearer/KV credential scrubbing (`sanitize_log_text`, `sanitize_exception_message`), Pydantic HTTP 422 `input` stripping on credential fields, automatic `LIVE -> simulation_mode=False` coercion blocking synthetic generation (`403`), and BOM-free ACL-restricted `.env` generation in `setup.ps1`.
5. **Go Telemetry Race, WAL Recovery & Supply-Chain / Pages Verification:**
   - Added `queueMu` close-race protection, startup `ReplayPendingFromSpool`, CGNAT & `MaxRetries` bounds validation, structured `slog` JSON logging, atomic Windows checkpoints, and expanded Go race/fuzz coverage (`gosec=0`, `govulncheck=0`).
   - Added `Cross-Origin-Resource-Policy: same-origin` (resolving ZAP `[90004]`), Docker `HEALTHCHECK` instructions (resolving Trivy `DS-0026`), GitHub Pages Node-24 SHA-pinned official actions, dead MeitY DPDP 2023 URL fix (`0` broken links across live GitHub Pages), and real Ed25519 manifest signature checks in `verify-release.ps1`, `verify-release.sh`, and CI.
