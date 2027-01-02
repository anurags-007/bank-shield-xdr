# Release History & Integrity Manifests

BANK-SHIELD XDR follows semantic versioning with explicit laboratory and operational boundaries. Previous release tags remain immutable on GitHub.

---

## Release Timeline

| Tag | Status | Scope & Key Highlights |
|---|---|---|
| **`v2.2.0-distributed-lab-rc.1`** | **Distributed Release Candidate (`feat/v2.2-distributed-platform`)** | **Distributed Ingestion Gateway & NATS JetStream (`services/go-telemetry/internal/{gateway,broker}`):** Bounded concurrency, TLS/mTLS + anti-spoof `403`, idempotent LRU/TTL deduplication, `429` rate limit + WAL spool fallback + Prometheus `/metrics`, plus optional NATS JetStream `BSX_EVENTS`/`BSX_DLQ` & per-org subject isolation. **Distributed Rust `2.2.0-rust` (`ABI v3`):** Parallel `DetectionWorkerPool`, event-time watermarks & `allowed_lateness_secs`, per-org `StatefulCorrelator`, hot reload, checkpoint export/restore, standalone `bsx-worker` daemon (`100` rules, `1M` events @ `131,716.0` eps, `99.03 MB` RSS), and OCSF v1.3.0 normalization (`11+` sources preserving ECS v2.0). **OpenSearch 2.18 + Multi-Tenancy (`20270102_0019`):** Time-based indexes, ISM policy, bounded org-scoped search, `SearchIndexOutbox` recovery + SQL fallback, `organizations` isolation (`403 TENANT_BOUNDARY_VIOLATION`), PostgreSQL Row-Level Security (`bsx_tenant_reader`), Enterprise SOC views (`DistributedPipelineView`, `LogExplorerView`, `OrganizationsView`), Profile B HA/monitoring configs, and `v1.20.2` `klauspost/compress` CVE fix (`0` Trivy vulns, `DELTA_PAISE=0`). |
| **`v2.1.0-live-lab-rc.1`** | **LIVE-First Prerelease** | **LIVE-first defaults** (`OPERATING_MODE=LIVE`, `SIMULATION_MODE=false`, isolated `live/`/`simulation/`/`replay/`/`test/` storage namespaces, `20270101_0018`), loopback single-use `.bootstrap_setup_token` TOTP bootstrap + 8 recovery codes + operator password lifecycle & CSRF Origin checks, single-use agent enrollment tokens issuing revocable `bsxag_...` per-agent credentials + strict `agent_id` isolation (`20261231_0017`–`0018`), Go `TestDefaultQueueCapacity4096Backpressure` + TLS 1.2+/mTLS + Windows `Application`/`System`/`Defender`/`PowerShell` & Linux `journald`/`auth`/`auditd` + `sysinv`, Rust `2.1.0-rust` ECS normalizer + stateful correlator + PE/ELF/ZIP inspection (`100` rules, `1M` @ `100,024.2` eps, `384.29 MB` RSS), FIM (`config:approve` SoD), strict SemVer CVE/KEV/EPSS + CycloneDX Asset SBOM, validation-calibrated UNSW-NB15 & ULB OpenML-1597 (with disjoint deduplicated holdout split), blocking OWASP ZAP CI (`.zap/rules.tsv`), `3660.0s` (`61m`) soak (`DELTA_PAISE=0`), and `128.8s` cached-psutil LIVE CPU benchmark (`backend 0.0–16.7%`, `collector 0.0–3.5%`). |
| **`v2.0.0-live-lab-rc.2`** | **Latest Security-Hardened Prerelease** | Closed all 13 actionable CodeQL alerts (`py/full-ssrf`, `py/polynomial-redos`, `py/regex-injection`, `py/stack-trace-exposure`, `py/clear-text-logging`) + verified/dismissed Alert #5 (`0` open alerts), added `google-re2` linear-time regex & Rust quantifier parity, blocked CGNAT/IPv6-transition SSRF & proxy env leaks, removed `pillow 13.0.0` (`CVE-2026-137940`) from runtime `.venv`, hardened Go WAL startup replay & shutdown concurrency (`gosec=0`, `govulncheck=0`), enforced `LIVE`-mode synthetic isolation, fixed dead external/internal docs links (`0` 404s), and enabled Ed25519 manifest signature checks (`86/86` pytest, `DELTA_PAISE=0`). |
| `v2.0.0-live-lab-rc.1` | Prior Prerelease | Polyglot Rust Security Engine (`2.1.0-rust`, `PyO3 0.29.3`), Go Telemetry Collector with live Windows `Application` + `System` channels, Phase 17A AES-256-GCM MFA encryption (`20261230_0013`), isolated `LIVE`/`REPLAY`/`SIMULATION`/`TEST` modes, NSL-KDD (`91.685%` recall) + Loghub + OTRF + CISA KEV + Feodo evaluations. |
| **`v1.3.1-profile-a-lab`** | **Stable Baseline** | `14` remediated security controls across step-up MFA, single-use monotonic TOTP lock (`20261225_0012`), single-use SSE stream tickets, SSRF DNS pinning, SIEM ReDoS regex guards, forensic plaintext wipe, and pure ASGI CSP/body caps. |
| `v1.3.0-profile-a-lab` | Archived Tag | 7 flagship end-to-end scenarios (`DELTA_PAISE = 0`), 100k SIEM checkpoint processing, bundled Ed25519 manifests, and SOC onboarding. |
| `v1.2.0-profile-a-lab` | Archived Tag | Wazuh/Splunk-inspired dark/light SOC frontend (`38` views), Pure ASGI middleware, keyset SIEM pagination, and Profile B Compose blueprints. |
| `v1.1.0-profile-a-lab` | Archived Tag | SQLite WAL pooling, durable background job queue, N+1 query reduction, and Locust/soak performance baselines. |
| `v1.0.0-profile-a-lab` | Archived Tag | Core FastAPI banking ledger, Maker-Checker dual control, Phase 1–10 SIEM/Fraud/Graph/SOAR/GRC modules, and Ed25519 checkpoints. |

---

## Supply-Chain & Release Verification

Every release tracks integrity verification artifacts in `release/`:
- Unified multi-language **CycloneDX SBOM** (`release/sbom.cdx.json`, `383` components across Python, Node.js, Rust, Go)
- **SHA-256 Checksums** (`release/SHA256SUMS.txt`, LF-normalized for Linux CI verification)
- **Ed25519 Checkpoints & Manifests** (`scripts/verify_checkpoint.py`, `scripts/verify-release.ps1`)
- Detailed changelog: [CHANGELOG.md on GitHub](https://github.com/anurags-007/bank-shield-xdr/blob/main/CHANGELOG.md)
