# Release History & Integrity Manifests

BANK-SHIELD XDR follows semantic versioning with explicit laboratory and operational boundaries. Previous release tags remain immutable on GitHub.

---

## Release Timeline

| Tag | Status | Scope & Key Highlights |
|---|---|---|
| **`v2.0.0-live-lab-rc.1`** | **Latest Prerelease** | Polyglot Rust Security Engine (`2.1.0-rust`, `PyO3 0.29.3`), Go Telemetry Collector with live Windows `Application` + `System` channels, Phase 17A AES-256-GCM MFA encryption (`20261230_0013`), isolated `LIVE`/`REPLAY`/`SIMULATION`/`TEST` modes, NSL-KDD (`91.685%` recall) + Loghub + OTRF + CISA KEV + Feodo evaluations, zero HIGH/CRIT across Trivy/OSV/Grype/`cargo-audit`/gosec, and 7/7 + 3/3 GitHub Actions CI + CodeQL verification. |
| **`v1.3.1-profile-a-lab`** | **Stable Baseline** | `14` remediated security controls across step-up MFA, single-use monotonic TOTP lock (`20261225_0012`), single-use SSE stream tickets, SSRF DNS pinning, SIEM ReDoS regex guards, forensic plaintext wipe, and pure ASGI CSP/body caps. |
| `v1.3.0-profile-a-lab` | Archived Tag | 7 flagship end-to-end scenarios (`DELTA_PAISE = 0`), 100k SIEM checkpoint processing, bundled Ed25519 manifests, and SOC onboarding. |
| `v1.2.0-profile-a-lab` | Archived Tag | Wazuh/Splunk-inspired dark/light SOC frontend (`38` views), Pure ASGI middleware, keyset SIEM pagination, and Profile B Compose blueprints. |
| `v1.1.0-profile-a-lab` | Archived Tag | SQLite WAL pooling, durable background job queue, N+1 query reduction, and Locust/soak performance baselines. |
| `v1.0.0-profile-a-lab` | Archived Tag | Core FastAPI banking ledger, Maker-Checker dual control, Phase 1–10 SIEM/Fraud/Graph/SOAR/GRC modules, and Ed25519 checkpoints. |

---

## Supply-Chain & Release Verification

Every release tracks integrity verification artifacts in `release/`:
- Unified multi-language **CycloneDX SBOM** (`release/sbom.cdx.json`, `375` components across Python, Node.js, Rust, Go)
- **SHA-256 Checksums** (`release/SHA256SUMS.txt`, LF-normalized for Linux CI verification)
- **Ed25519 Checkpoints & Manifests** (`scripts/verify_checkpoint.py`, `scripts/verify-release.ps1`)
- Detailed changelog: [CHANGELOG.md on GitHub](https://github.com/anurags-007/bank-shield-xdr/blob/main/CHANGELOG.md)
