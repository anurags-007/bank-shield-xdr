# Contributing to BANK-SHIELD XDR

Thank you for contributing to **BANK-SHIELD XDR** (*Detect. Correlate. Investigate. Protect.*).

## 1. Local Contributor Setup

```powershell
git clone https://github.com/anurags-007/bank-shield-xdr.git
cd bank-shield-xdr
# Windows PowerShell (Profile A + Rust/Go toolchains):
powershell -ExecutionPolicy Bypass -File scripts\setup.ps1
# Linux / macOS:
./scripts/setup.sh
```

Never commit `.env`, SQLite `.db`/WAL files, `backend/data/datasets/`, private signing keys, or compiled binaries (`.exe`, `.pyd`).

## 2. Polyglot Engineering & Security Standards

1. **Modular Language Boundaries:** Keep SIEM regex/IOC/syslog/forensic primitives in `services/rust-security-engine/` (`#![forbid(unsafe_code)]`), telemetry collection/buffering in `services/go-telemetry/`, control-plane/ledger/ML/SOAR in `backend/app/`, and UI modules in `frontend/src/`.
2. **Financial Integrity:** Always use exact integer paise (`BigInteger`) for monetary amounts and preserve Maker-Checker dual control (`CREATED -> PENDING_APPROVAL -> APPROVED -> RISK_REVIEW -> EXECUTED`) with `DELTA_PAISE = 0`.
3. **Access Control & Validation:** Every new endpoint must enforce `require_permissions(...)`, object ownership checks where applicable, strict Pydantic (`StrictSchema`), and hash-chained `AuditLog` entries.
4. **Operating Modes:** Preserve strict isolation between `LIVE`, `REPLAY`, `SIMULATION`, and `TEST`; never synthesize fake events in `LIVE` mode.
5. **Data Governance:** Use synthetic identities or verified public open-license datasets (`CISA KEV`, `Feodo`, `Loghub`, `NSL-KDD`, `OTRF`); never upload real customer PII or executable malware.

## 3. Required Verification Commands

Before opening a pull request:

```powershell
# Python backend & SAST
cd backend
..\.venv\Scripts\ruff.exe check app tests
..\.venv\Scripts\bandit.exe -r app -q
..\.venv\Scripts\pytest.exe -q

# Rust security engine (requires PYO3_PYTHON on Windows)
cd ..\services\rust-security-engine
$env:PYO3_PYTHON = "..\..\.venv\Scripts\python.exe"
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test --workspace

# Go telemetry collector
cd ..\go-telemetry
go vet ./...
go test ./...

# Frontend
cd ..\..\frontend
npm test -- --run
npx tsc --noEmit
npm run build
```

## 4. Responsible Security Disclosure

**Do not report security vulnerabilities in public GitHub Issues.** Follow [SECURITY.md](SECURITY.md) for private disclosure via GitHub Private Vulnerability Reporting.
