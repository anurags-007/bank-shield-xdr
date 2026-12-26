# BANK-SHIELD XDR v1.0.0-profile-a-lab Release Notes

**Release Date:** 2026-12-26  
**Release Classification:** Profile A Standalone Laboratory Release Verified (`v1.0.0-rc.1` candidate for multi-profile Linux/Docker promotion)  
**Authoritative Baseline Tag Before Phase 10:** `phase9-verified-baseline`

## Highlights
1. **End-to-End 10-Phase Banking Security & Fraud Stack:** Virtual synthetic Indian banking simulator, integer-paise double-entry ledger, Maker-Checker controls, 84-rule SIEM + MITRE ATT&CK v16.1, calibrated fraud ML + SHAP explainability, contextual mule graph detection + AML cases, ATO/UEBA/Insider/API/TI analytics, 28 cross-domain correlation rules, 15-playbook dual-control TOTP SOAR + AES-256-GCM forensics, and Enterprise GRC.
2. **Phase 10 Security Hardening (`20261225_0010`):**
   - Ed25519 asymmetrically signed Merkle audit checkpoints with key rotation and standalone offline verifier (`scripts/verify_checkpoint.py`).
   - Atomic single-use TOTP time-step replay prevention (`totp_used_steps`).
   - Live RBAC Zero Trust enforcement (8h max session age, auditor read-only deny, entity risk >= 85 step-up MFA gate).
   - OIDC `RS256`/`ES256`/`EdDSA` JWKS + S256 PKCE validation.
   - 5-track Compliance Control status honesty (`technical`, `lab_verification`, `org_assessment`, `audit`, `formal`).
3. **Resilience & Empirical Benchmarking:**
   - Verified SQLite concurrency (`0` errors across 5/15/30/50 distinct-IP concurrent load tiers, plus single-IP DoS HTTP 429 protection).
   - Verified 30s memory soak (`10,652` requests, `+1.30 MB` RSS growth, `0` non-rate-limit errors) and `4/4` fault injections.
   - Verified 13-stage full DR recovery (`0.43s` full RTO, `0` paise ledger drift) and live Chrome E2E (`0` console/404 errors).
4. **Operational Scripts & Documentation:** Cross-platform `.ps1`/`.sh` lifecycle scripts (`scripts/`), SQLite-to-PostgreSQL migration script, hardened `docker-compose.enterprise-lab.yml`, 18 Mermaid architecture diagrams (`docs/16-architecture-diagrams.md`), and acceptance matrix (`release/acceptance-matrix.md`).

## Known Limitations & Non-Goals
- Profile B containers (`PostgreSQL 16`, `Valkey`, `Wazuh`, `OpenSearch`, `Neo4j CE`, `Shuffle`, `Keycloak`, `OpenBao`, `Grafana/OTel`) and absent host CLI scanners (`docker`, `semgrep`, `gitleaks`, `trivy`, `grype`, `locust`, `playwright`) were **not** executed live on this Windows host.
- Local audit anchors set `is_true_worm=False` (`NOT_LIVE_VERIFIED`).
- No RBI, CERT-In, DPDP, PCI DSS, ISO/IEC 27001 certification or production banking readiness is claimed.
