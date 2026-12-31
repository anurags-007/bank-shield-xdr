# BANK-SHIELD XDR — Deployment Profiles (`v2.0.0-live-lab-rc.1`)

BANK-SHIELD XDR separates local Windows laboratory execution (requiring zero Docker/WSL2), CI-verified database/cache integration, and reference enterprise blueprints so verified capabilities are never conflated with unverified components.

---

## Profile Comparison & Verification Status

| Capability | Profile A: Native Live Lab (`GO`) | Profile B: Enterprise Integration Lab (`CONDITIONAL_GO` / `BLOCKED`) | Profile C: Enterprise Reference (`NO_GO`) |
|---|---|---|---|
| **Target Environment** | Windows 11/10 (`<= 16 GB` RAM) or Linux bare-metal | GitHub Ubuntu 24.04 CI (`postgres:16-alpine`, `valkey:8-alpine`) + Compose blueprint (`32 GB` RAM) | Multi-AZ HA cluster (Reference design only) |
| **Core Engines** | Rust `2.1.0-rust` (`PyO3 0.29.3`), Go `1.24`, Python `3.12` FastAPI, React `18` UI | Same | Horizontally scaled services |
| **Live Telemetry** | Go collector `wevtutil.exe` (`Application`, `System` **LIVE_LAB_VERIFIED**; `Security`/`Defender`/`PowerShell` pending elevation) | Same + optional Wazuh/Suricata/Zeek adapters (**Fixture-only / `BLOCKED` locally**) | Distributed collector fleet |
| **Database & Cache** | SQLite WAL (`0001`–`0013`) + bounded in-process TTL cache | **PostgreSQL 16 + Valkey 8** (`CI-verified` on GitHub Ubuntu 24.04; **blocked locally** without Docker/WSL2) | Managed PostgreSQL HA + Valkey cluster + Kafka |
| **KMS & Cryptography** | Windows DPAPI / POSIX `0600` local KEK + AES-256-GCM MFA/Vault + Ed25519 checkpoints | OpenBao Transit provider + Keycloak OIDC (**Fixture-only / `BLOCKED` locally**) | Hardware HSM KMS + S3 Object Lock true WORM |
| **SIEM, Graph & ML** | `84` SIEM + `28` CORR7 rules, NetworkX + `MULE-001`–`015`, Shadow Fraud/Network ML | Optional Neo4j CE, OpenSearch, MISP, Shuffle (**`BLOCKED` locally**) | Dedicated ML serving + validated real banking data |
| **Dataset Replay (`REPLAY`)** | Verified: NSL-KDD (`91.685%` recall), Loghub (`4,000` lines), OTRF (`6,026` records), CISA KEV + Feodo | Same | Continuous pipeline |

---

## Profile A — Windows 16 GB Resource Budget (No Docker Required)

| Component | Binding & Storage | Runtime Characteristics |
|---|---|---|
| `FastAPI Backend (Uvicorn)` | `127.0.0.1:8000` | Includes in-process `bankshield_rust_engine` (`2.1.0-rust`), NetworkX, XGBoost/Scikit-learn |
| `Go Telemetry Collector` | `127.0.0.1:<port>` + disk WAL spool | Polls authorized `Application,System` channels (`winlog_checkpoint.json`), forwards with Bearer auth |
| `Frontend Preview (Vite)` | `127.0.0.1:4173` | Pre-built React/TypeScript bundle (`38` views, `0` public exposure by default) |
| `SQLite WAL` | Local file DB (`>= 4 GB` disk) | Migrations `0001`–`0013`, `BigInteger` paise precision, `DELTA_PAISE = 0` |
