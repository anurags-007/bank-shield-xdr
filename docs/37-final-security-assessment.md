# BANK-SHIELD XDR — Public Security Assurance Summary (`v1.3.1-profile-a-lab`)

**Document ID:** `DOC-37`  
**Advisory Reference:** [`release/ADVISORY_v1.3.1.md`](../release/ADVISORY_v1.3.1.md)  
**Scope:** Sanitized Public Summary of Phase 15 / 15B Security Hardening, Automated Scans, Financial Integrity & Known Scope Boundaries

> [!NOTE]
> Per responsible disclosure policy, detailed internal exploit reproduction scripts, raw scanner dumps, internal human-risk worksheets, and unredacted vulnerability workbooks are intentionally retained outside the public repository.

---

## 1. Assessment Scope & Remediation Totals

| Metric | Result | Notes |
|---|---|---|
| **Assessment Target** | `v1.3.0-profile-a-lab` -> `v1.3.1-profile-a-lab` | `114` backend Python modules, React/TS frontend, Docker/Nginx configs, operational scripts |
| **Actionable Technical Findings Identified** | **14** | `0` Critical · `6` High · `6` Medium · `2` Low (incl. `5` original P0 release blockers) |
| **Actionable Findings Remediated & Verified** | **14 / 14 (`100%`)** | Covered by dedicated regression & negative auth tests in `backend/tests/test_phase15_security_remediation.py` |
| **Accepted Residual Lab Design Note (`BSX-013`)** | **1** (`LOW`) | DB-resident key wrapping in Profile A `LOCAL_KEY_STORE_SIM`, plaintext `User.mfa_secret` DB column, non-prod ephemeral JWT fallback |
| **Blocked External Tools (`BSX-BLK-01`)** | **12 CLIs** | `docker`, `docker-compose`, `psql`, WSL2, `semgrep`, `gitleaks`, `trivy`, `grype`, `syft`, `osv-scanner`, `zaproxy`, `eslint` CLI |

---

## 2. Executed Security Tools & Regression Gates (`v1.3.1-profile-a-lab`)

| Check / Tool | Scope | Observed Result |
|---|---|---|
| **Ruff** (`ruff check app tests`) | Backend `app` & `tests` | **PASS (`0` issues)** |
| **Bandit** (`bandit -r app -q`) | Backend Python SAST | **PASS (`0` issues)** |
| **`pip check` & `pip-audit`** | Active `.venv` dependencies (PyPI & OSV) | **PASS (`0` CVEs)** |
| **`npm audit` & `npm audit --omit=dev`** | `frontend/package-lock.json` | **PASS (`0` vulnerabilities)** |
| **TypeScript & Vite** (`tsc --noEmit`, `vite build`) | Frontend TypeScript & production bundle | **PASS (`0` errors)** |
| **Full Backend Suite (`pytest -q`)** | `64` automated test suites (incl. Phase 15 security & Playwright Chrome E2E) | **PASS (`64 passed, 0 failed`)** |
| **Frontend Suite (`vitest run`)** | Component & auth state tests | **PASS (`10 passed`)** |
| **Financial Ledger Reconciliation** | `scripts/healthcheck.ps1` + Flagship A–G + Clean Install | **PASS (`LEDGER_BALANCED=True`, `DELTA_PAISE=0`)** |
| **Live Local HTTP Wire Probe** | Disposable Uvicorn instance (`127.0.0.1`) | **PASS** (CSP/XFO/nosniff headers, `/metrics` `401`/`200`, `?token=` `401`, `?ticket=` `200`, replay `401`) |
| **Git History & Tracked Secret Hygiene** | Repository history & tracked text files | **PASS (`0` live secrets; `0` tracked `.env`/`.db`/`.pem`/`.key`)** |
| **`Semgrep` / `Gitleaks` / `OWASP ZAP` / `Trivy` / `Grype` / `Syft` / `OSV-CLI`** | External host binaries | **`BLOCKED`** — Not installed on Windows 11 verification host; not fabricated |

---

## 3. Hardened Security Domains Verified

1. **Authentication, MFA & Sessions:** Step-up password + TOTP verification and sibling-session revocation on active MFA reset; monotonic single-use TOTP lockouts (`20261225_0012`); atomic refresh rotation preserving 8-hour TTL; 30s single-use SSE stream tickets with live session re-validation.
2. **Authorization & Double-Entry Ledger:** Creator-scoped idempotency + account access verification (`409` on cross-actor collision); `system:admin` lock on background job queue controls; `10^13` / `10^14` / `10^15` paise int64 ceilings (`422`); atomic concurrent reversal locks (`409`).
3. **SSRF, SIEM Rules, Forensics & ASGI Middleware:** Pre-connect DNS-pinned SSRF checks & strict TLS on OIDC/SIEM adapters; structural ReDoS parser guards; unencrypted `.bin` removal post-AES-256-GCM encryption + atomic restricted temp snapshots; authenticated `/metrics`, CSP, sanitized `X-Correlation-ID`, streamed body size guards, and unprivileged Nginx config.

---

## 4. Non-Certification & Scope Boundaries

- **Laboratory Scope Only:** All validation relies on synthetic banking data in Profile A (SQLite WAL). Live Profile B containers (`PostgreSQL`, `Wazuh`, `OpenSearch`, `Neo4j`, `Keycloak`) remain `BLOCKED` on the Windows verification host.
- **No Regulatory Certification:** Technical verification does not establish RBI, CERT-In, DPDP, PCI DSS, ISO/IEC 27001 certification, third-party penetration sign-off, or production banking readiness.
