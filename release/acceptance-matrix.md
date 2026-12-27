# BANK-SHIELD XDR v1.3.1 — Final Release Acceptance Matrix

**Release Version:** `v1.3.1-profile-a-lab`  
**Tagline:** *Detect. Correlate. Investigate. Protect.*

> **Non-Certification & Scope Notice:** `PASS` indicates verified Profile A laboratory correctness with strictly synthetic data. No regulatory certification or production readiness is claimed. `PARTIAL` / `BLOCKED` denote optional Profile B containers or external CLI tools absent on this Windows workstation.

| Area | Acceptance | Observed Evidence |
| :--- | :---: | :--- |
| Core Application (FastAPI + Pure ASGI + Durable Worker) | `PASS` | `64` pytest suites, Ruff `0`, Bandit `0`, CSP & chunked cap |
| Authentication, MFA & Session Security | `PASS` | Argon2id, step-up MFA reset, global TOTP lockouts, atomic refresh, single-use SSE tickets |
| Double-Entry Banking Ledger & Maker-Checker | `PASS` | Integer paise, `1e13`/`1e14` overflow ceilings, actor-scoped idempotency, `DELTA_PAISE=0` |
| SIEM Ingestion, 84 Rules & 100k Checkpoint Restart | `PASS` | `102,001` submitted -> `100,001` drained after crash/restart (`0` skipped, `20` alerts) |
| Fraud ML & SHAP Explainability | `PASS` | 32 PIT features, calibrated XGBoost/RF + SHAP XAI (synthetic caveat noted) |
| Mule Graph Intelligence & AML | `PARTIAL` | NetworkX (`<=80` nodes, merchant context) `PASS`; Neo4j CE `BLOCKED` on host |
| UEBA, ATO, Insider, API & Network/Endpoint Analytics | `PARTIAL` | Analytic engines & fixture adapters verified; live Wazuh/Suricata/Zeek `BLOCKED` |
| Unified Correlation (28 `CORR7-*`) & Threat Hunting | `PASS` | `EvidenceDependencyGroup` anti-double-counting + HTTP `400` hunt allowlist |
| SOAR & Incident Response | `PASS` | 17-state NIST CSF lifecycle, 15 DAG playbooks, TOTP `params_sha256` dual control |
| Digital Forensics Vault & Evidence Integrity | `PASS` | AES-256-GCM vault, custody chain, legal holds, multi-page PDF 1.4/ZIP |
| Enterprise Compliance & GRC | `PASS` | 16 frameworks, 110 controls (`formal_compliance_status='NOT_CERTIFIED_LAB_ONLY'`) |
| Enterprise Frontend, Branding & Onboarding | `PASS` | Original shield SVG logo, `OnboardingGuide`, 38 views, 24 Chrome PNGs, `10/10` Vitest |
| Accessibility & Contrast Verification | `PARTIAL` | Semantic buttons/inputs & Dark/Light contrast tokens verified; manual AT audit pending |
| Performance & Sustained Soak | `PASS` | Pooled `15c p95=155.88 ms`, Maker `50/50 201` `p95=22.93 ms`, `120s` soak `0` errors |
| Security Testing (Local + External CLIs) | `PARTIAL` | Ruff/Bandit/`pip-audit`/`npm audit`/regex scan clean (`0`); ZAP/Semgrep/Gitleaks `BLOCKED` |
| Installation & Clean-Room Verification | `PASS` | `setup.ps1|sh`, `reset-demo.ps1|sh`, `verify_clean_install.py` (`0.265s` DR RTO, `DELTA=0`) |
| Documentation, Whitepaper PDF, OpenAPI & Portfolio | `PASS` | `docs/27`–`40`, Chrome PDF `88 KB`, `mkdocs.yml`, OpenAPI `317` paths, 105 Q&A |
| Flagship Demonstration Scenarios (`A`–`G`) | `PASS` | `7/7` scenarios passed end-to-end (`scripts/run_flagship_scenarios.py`) |
| Live Infrastructure Integrations (Profile B) | `BLOCKED` | PostgreSQL, Valkey, Docker, Wazuh, OpenSearch, Neo4j, Keycloak absent on Windows host |
| Release Integrity & Packaging | `PASS` | CycloneDX SBOM, `SHA256SUMS.txt`, external-key Ed25519 signature, [`release/ADVISORY_v1.3.1.md`](ADVISORY_v1.3.1.md) |
| Publication Security Hygiene | `PASS` | `0` tracked secrets/`.env`/`.db`; Phase 11 username paths redacted (`FIND-P13-001`) |
