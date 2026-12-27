# BANK-SHIELD XDR — Known Limitations & Scope Boundaries (`v1.3.1-profile-a-lab`)

**Document ID:** `DOC-39`  
**Phase:** 16 — Honest Risk, Infrastructure & Research Disclosure

---

## 1. Synthetic Telemetry & Model Limitations
- All customer accounts, balances, PAN/phone strings, UPI/IMPS/NEFT/RTGS flows, and attack indicators are synthetic (`Faker` + seeded `NumPy`).
- High precision/recall on synthetic cohorts reflects clean feature engineering without leakage—**not** real-world banking generalization.
- Experimental **Graph ML** (`network_ml.py`) remains strictly in shadow mode; deterministic contextual rules (`MULE-001`–`015`) govern alerts.

## 2. Host & Profile B Container Boundaries
- Verified live on Windows 11 (`15.43 GB` RAM, `SQLite WAL`, native `Uvicorn` + `React` + `NetworkX` + `Chrome`).
- Live **`PostgreSQL 16`**, **`Valkey 8`**, **`Wazuh`**, **`OpenSearch`**, **`Neo4j CE`**, **`Suricata`**, **`Zeek`**, **`Keycloak`**, **`OpenBao`**, **`MISP`**, **`Shuffle`**, and **`Prometheus`/`Grafana`/`OTel`** servers remain **`BLOCKED`** on the verification host due to absent `Docker Engine` / `WSL2` / `psql`.
- Associated Python/JSON adapters (`Wazuh`, `OpenSearch`, `Suricata EVE`, `Zeek`, `Keycloak JWKS`, `STIX/MISP`) remain **`FIXTURE_VERIFIED`** until tested against live containers on Linux.

## 3. Security Tooling & Technical Control Boundaries
- **Executed Locally:** `Ruff`, `Bandit`, `pip check`, `pip-audit` (PyPI & OSV), `npm audit` (runtime & full), `tsc --noEmit`, regex/history hygiene scans, Playwright E2E, and live local HTTP probes.
- **`BLOCKED` on Windows Host:** `Gitleaks`, `Semgrep`, `OWASP ZAP`, `Trivy`, `Grype`, `Syft`, `OSV-Scanner`, `ESLint` CLI (`NOT_FOUND` on host PATH). GitHub Actions CI defines `pip-audit`, `npm audit`, `Bandit`, `Ruff`, and tracked-secret guardrails for Linux runners.
- **Residual Laboratory Key Store (`BSX-013`):** Profile A `LOCAL_KEY_STORE_SIM` stores wrapped AES/Ed25519 keys inside SQLite `encryption_key_versions`, `User.mfa_secret` is stored unencrypted in SQLite, and non-production omits a static `JWT_SECRET_KEY` with an ephemeral per-process fallback. Production requires an external KMS/HSM and explicit secrets.
- **Regex Engine Caveat:** `safe_compile_regex()` rejects nested quantifiers, quantified alternations, backreferences, lookarounds, and excessive wildcards with strict length caps, but Python `re` remains a backtracking NFA engine; true worst-case linear matching requires `google-re2`.
- **Storage Erasure Caveat:** Overwrite + unlink of plaintext vault blobs in Python removes OS directory references cleanly, but cannot guarantee physical flash cell erasure on SSD wear-leveling hardware or historical SQLite WAL pages.

## 4. Cryptographic, WORM & Availability Boundaries
- **Local Anchor Immutability (`FIND-003`):** File-system audit anchors report `is_true_worm=False` / `external_worm_status="NOT_LIVE_VERIFIED"` until backed by S3 Object Lock / hardware WORM.
- **Release Signer Identity (`FIND-P11-003`):** `release-manifest.sig.json` verifies integrity against the bundled Ed25519 public key; external CA/HSM/Sigstore trust is required for third-party supply chain distribution.
- **Soak Duration:** Representative sustained mixed TCP soak runs for bounded session duration (`90s` in Phase 12; `120s` in Phase 13) rather than a multi-hour distributed cluster burn-in.
- **Media & Site Tools:** `mkdocs` and video screen recording (`OBS`/`ffmpeg`) are absent on host; complete `mkdocs.yml` + docs tree and synchronized video script package are supplied without claiming pre-recorded `.mp4` output.

## 5. Non-Certification Statement
- **Compliance Frameworks (`16` / `110` controls):** Technical control status, laboratory test evidence, and organizational requirements are tracked separately; `formal_compliance_status` remains explicitly **`NOT_CERTIFIED_LAB_ONLY`**.
