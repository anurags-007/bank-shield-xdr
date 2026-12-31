# Roadmap — BANK-SHIELD XDR

This roadmap records verified milestones and honest next steps without promising unverified production timelines.

## Completed Milestones
- **v1.0.0 – v1.3.1-profile-a-lab:** FastAPI banking ledger (`BigInteger` paise, `DELTA_PAISE=0`, Maker-Checker dual control), 84 SIEM + 28 CORR7 rules, XGBoost/RF + SHAP Fraud ML, NetworkX Mule Graph + 15 rules, SOAR 17-state IR + DAG playbooks, AES-256-GCM Forensics Vault, Ed25519 audit checkpoints, React/TypeScript SOC UI (`38` views), and `14` security hardening remediations.
- **Phase 17A (Crypto & KMS):** Encrypted `User.mfa_secret` at rest (`20261230_0013`), envelope-wrapped DEKs outside SQLite, Windows DPAPI / Linux `0600` local KEK provider + OpenBao Transit adapter (`BSX-013` partial closure).
- **Phase 18 (Polyglot Modernization):** Rust security engine (`bsx-core`, `bsx-forensics`, `bsx-py` `2.1.0-rust` / `pyo3 0.29.3`, `#![forbid(unsafe_code)]`, linear-time regex & Aho-Corasick) + Go telemetry collector (`services/go-telemetry`) with durable WAL spool and dead-letter queue.
- **v2.0.0-live-lab-rc.1 (Live Ops & Security Closure):** Multi-mode provenance (`LIVE`, `REPLAY`, `SIMULATION`, `TEST`), live Windows `Application` + `System` Event Log collection (`wevtutil.exe`) with checkpoint persistence and restart recovery, NSL-KDD recall optimization (`91.685%` on `KDDTest+`), Loghub (`4,000` lines) and OTRF (`6,026` records) evaluations, full 343-operation OpenAPI RBAC audit, multi-scanner zero-vuln verification (`Trivy`, `OSV-Scanner`, `Grype`, `cargo-audit`, `gosec`), and GitHub Actions PostgreSQL 16 + Valkey 8 + Semgrep + OWASP ZAP Baseline CI.

## Near-Term Next Steps (v2.0.x -> v2.1.0)
1. **Elevated Windows Event Channels:** Verify live telemetry ingestion for `Security`, `Microsoft-Windows-Windows Defender/Operational`, and `Microsoft-Windows-PowerShell/Operational` in an authorized elevated Windows laboratory session.
2. **Sustained Burn-In:** Run a multi-hour (`>= 60` min) local Windows collector + backend + Go spool recovery soak benchmark.
3. **Profile B Local Container Lab:** Verify `docker-compose.enterprise-lab.yml` (`OpenBao`, `Keycloak`, `Wazuh`, `OpenSearch`, `Neo4j`, `Suricata`, `Zeek`) end-to-end on a Linux/WSL2 Docker host.
4. **Network & Fraud ML Calibration:** Evaluate modern CICIDS2017 / UNSW-NB15 / Bank Account Fraud public datasets (closing NSL-KDD `R2L` 66.21% recall gap and keeping Fraud ML shadow-gated until real-data validation completes).
5. **Immutable Audit & Independent Assessment:** Wire S3 Object Lock WORM storage for Ed25519 audit anchors and conduct an independent third-party human penetration test before considering pilot deployments.
